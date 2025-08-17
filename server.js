const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const cors = require('cors');
const { Server } = require('socket.io');
const http = require('http');
const multer = require('multer');
const path = require('path');
require('dotenv').config();

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: "http://localhost:3000",
    methods: ["GET", "POST"]
  }
});

// Middleware
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads'));

// File upload configuration
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    cb(null, Date.now() + '-' + Math.round(Math.random() * 1E9) + path.extname(file.originalname));
  }
});

const upload = multer({
  storage: storage,
  limits: {
    fileSize: 10 * 1024 * 1024 // 10MB limit
  },
  fileFilter: (req, file, cb) => {
    const allowedTypes = /jpeg|jpg|png|gif|mp4|webm|pdf|doc|docx/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = allowedTypes.test(file.mimetype);
    
    if (extname && mimetype) {
      return cb(null, true);
    } else {
      cb(new Error('Invalid file type'));
    }
  }
});

// Database configuration
const dbConfig = {
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASS || '',
  database: process.env.DB_NAME || 'chatapp'
};

// Email configuration
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

// JWT Secret
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';

// Database connection
let db;

async function initDB() {
  try {
    db = await mysql.createConnection(dbConfig);
    console.log('Connected to MySQL database');
    
    // Create tables if they don't exist
    await createTables();
  } catch (error) {
    console.error('Database connection failed:', error);
  }
}

async function createTables() {
  // Users table
  await db.execute(`
    CREATE TABLE IF NOT EXISTS users (
      id INT AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(50) UNIQUE NOT NULL,
      email VARCHAR(100) UNIQUE NOT NULL,
      password VARCHAR(255) NOT NULL,
      avatar VARCHAR(255) DEFAULT NULL,
      status ENUM('online', 'offline', 'away') DEFAULT 'offline',
      last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      is_verified BOOLEAN DEFAULT FALSE,
      verification_token VARCHAR(255) DEFAULT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )
  `);

  // Chat rooms table
  await db.execute(`
    CREATE TABLE IF NOT EXISTS chat_rooms (
      id INT AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      description TEXT,
      type ENUM('public', 'private') DEFAULT 'public',
      created_by INT,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (created_by) REFERENCES users(id)
    )
  `);

  // Room members table
  await db.execute(`
    CREATE TABLE IF NOT EXISTS room_members (
      id INT AUTO_INCREMENT PRIMARY KEY,
      room_id INT,
      user_id INT,
      role ENUM('admin', 'member') DEFAULT 'member',
      joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (room_id) REFERENCES chat_rooms(id) ON DELETE CASCADE,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      UNIQUE KEY unique_membership (room_id, user_id)
    )
  `);

  // Messages table
  await db.execute(`
    CREATE TABLE IF NOT EXISTS messages (
      id INT AUTO_INCREMENT PRIMARY KEY,
      room_id INT,
      sender_id INT,
      content TEXT NOT NULL,
      type ENUM('text', 'image', 'file') DEFAULT 'text',
      file_url VARCHAR(255) DEFAULT NULL,
      reply_to INT DEFAULT NULL,
      is_edited BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      FOREIGN KEY (room_id) REFERENCES chat_rooms(id) ON DELETE CASCADE,
      FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (reply_to) REFERENCES messages(id) ON DELETE SET NULL
    )
  `);

  // Private messages table
  await db.execute(`
    CREATE TABLE IF NOT EXISTS private_messages (
      id INT AUTO_INCREMENT PRIMARY KEY,
      sender_id INT,
      receiver_id INT,
      content TEXT NOT NULL,
      type ENUM('text', 'image', 'file') DEFAULT 'text',
      file_url VARCHAR(255) DEFAULT NULL,
      is_read BOOLEAN DEFAULT FALSE,
      is_edited BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (receiver_id) REFERENCES users(id) ON DELETE CASCADE
    )
  `);

  // Friend requests table
  await db.execute(`
    CREATE TABLE IF NOT EXISTS friend_requests (
      id INT AUTO_INCREMENT PRIMARY KEY,
      sender_id INT,
      receiver_id INT,
      status ENUM('pending', 'accepted', 'rejected') DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (receiver_id) REFERENCES users(id) ON DELETE CASCADE,
      UNIQUE KEY unique_request (sender_id, receiver_id)
    )
  `);

  console.log('Tables created successfully');
}

// Middleware to verify JWT token
const verifyToken = (req, res, next) => {
  const token = req.header('Authorization')?.replace('Bearer ', '');
  
  if (!token) {
    return res.status(401).json({ error: 'Access denied. No token provided.' });
  }
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    res.status(400).json({ error: 'Invalid token.' });
  }
};

// Auth Routes
app.post('/api/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;
    
    // Check if user already exists
    const [existingUsers] = await db.execute(
      'SELECT * FROM users WHERE email = ? OR username = ?',
      [email, username]
    );
    
    if (existingUsers.length > 0) {
      return res.status(400).json({ error: 'User already exists' });
    }
    
    // Hash password
    const hashedPassword = await bcrypt.hash(password, 12);
    
    // Generate verification token
    const verificationToken = jwt.sign({ email }, JWT_SECRET, { expiresIn: '1d' });
    
    // Create user
    const [result] = await db.execute(
      'INSERT INTO users (username, email, password, verification_token) VALUES (?, ?, ?, ?)',
      [username, email, hashedPassword, verificationToken]
    );
    
    // Send verification email
    const mailOptions = {
      from: process.env.EMAIL_USER,
      to: email,
      subject: 'Email Verification - ChatApp',
      html: `
        <h1>Welcome to ChatApp!</h1>
        <p>Please click the link below to verify your email:</p>
        <a href="http://localhost:3001/api/verify/${verificationToken}">Verify Email</a>
        <p>This link will expire in 24 hours.</p>
      `
    };
    
    await transporter.sendMail(mailOptions);
    
    res.status(201).json({
      message: 'User registered successfully. Please check your email for verification.',
      userId: result.insertId
    });
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/verify/:token', async (req, res) => {
  try {
    const { token } = req.params;
    const decoded = jwt.verify(token, JWT_SECRET);
    
    await db.execute(
      'UPDATE users SET is_verified = TRUE, verification_token = NULL WHERE email = ?',
      [decoded.email]
    );
    
    res.send('<h1>Email verified successfully!</h1><p>You can now login to your account.</p>');
  } catch (error) {
    res.status(400).send('<h1>Invalid or expired verification link</h1>');
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    const [users] = await db.execute(
      'SELECT * FROM users WHERE email = ?',
      [email]
    );
    
    if (users.length === 0) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    
    const user = users[0];
    
    if (!user.is_verified) {
      return res.status(400).json({ error: 'Please verify your email first' });
    }
    
    const isPasswordValid = await bcrypt.compare(password, user.password);
    
    if (!isPasswordValid) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    
    // Update user status to online
    await db.execute(
      'UPDATE users SET status = "online", last_seen = CURRENT_TIMESTAMP WHERE id = ?',
      [user.id]
    );
    
    const token = jwt.sign(
      { userId: user.id, username: user.username, email: user.email },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    
    res.json({
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        avatar: user.avatar,
        status: 'online'
      }
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// User Routes
app.get('/api/users', verifyToken, async (req, res) => {
  try {
    const [users] = await db.execute(
      'SELECT id, username, email, avatar, status, last_seen FROM users WHERE id != ? ORDER BY status DESC, username ASC',
      [req.user.userId]
    );
    
    res.json(users);
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/profile', verifyToken, upload.single('avatar'), async (req, res) => {
  try {
    const { username } = req.body;
    const avatarUrl = req.file ? `/uploads/${req.file.filename}` : null;
    
    let updateQuery = 'UPDATE users SET username = ?';
    let params = [username];
    
    if (avatarUrl) {
      updateQuery += ', avatar = ?';
      params.push(avatarUrl);
    }
    
    updateQuery += ' WHERE id = ?';
    params.push(req.user.userId);
    
    await db.execute(updateQuery, params);
    
    res.json({ message: 'Profile updated successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Chat Room Routes
app.post('/api/rooms', verifyToken, async (req, res) => {
  try {
    const { name, description, type = 'public' } = req.body;
    
    const [result] = await db.execute(
      'INSERT INTO chat_rooms (name, description, type, created_by) VALUES (?, ?, ?, ?)',
      [name, description, type, req.user.userId]
    );
    
    // Add creator as admin
    await db.execute(
      'INSERT INTO room_members (room_id, user_id, role) VALUES (?, ?, ?)',
      [result.insertId, req.user.userId, 'admin']
    );
    
    res.status(201).json({ roomId: result.insertId, message: 'Room created successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/rooms', verifyToken, async (req, res) => {
  try {
    const [rooms] = await db.execute(`
      SELECT r.*, u.username as creator_name, 
             (SELECT COUNT(*) FROM room_members WHERE room_id = r.id) as member_count
      FROM chat_rooms r
      JOIN users u ON r.created_by = u.id
      WHERE r.type = 'public' OR r.id IN (
        SELECT room_id FROM room_members WHERE user_id = ?
      )
      ORDER BY r.created_at DESC
    `, [req.user.userId]);
    
    res.json(rooms);
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/rooms/:roomId/join', verifyToken, async (req, res) => {
  try {
    const { roomId } = req.params;
    
    // Check if already a member
    const [existing] = await db.execute(
      'SELECT * FROM room_members WHERE room_id = ? AND user_id = ?',
      [roomId, req.user.userId]
    );
    
    if (existing.length > 0) {
      return res.status(400).json({ error: 'Already a member of this room' });
    }
    
    await db.execute(
      'INSERT INTO room_members (room_id, user_id) VALUES (?, ?)',
      [roomId, req.user.userId]
    );
    
    res.json({ message: 'Joined room successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Message Routes
app.get('/api/rooms/:roomId/messages', verifyToken, async (req, res) => {
  try {
    const { roomId } = req.params;
    const page = parseInt(req.query.page) || 1;
    const limit = 50;
    const offset = (page - 1) * limit;
    
    const [messages] = await db.execute(`
      SELECT m.*, u.username, u.avatar,
             reply_msg.content as reply_content,
             reply_user.username as reply_username
      FROM messages m
      JOIN users u ON m.sender_id = u.id
      LEFT JOIN messages reply_msg ON m.reply_to = reply_msg.id
      LEFT JOIN users reply_user ON reply_msg.sender_id = reply_user.id
      WHERE m.room_id = ?
      ORDER BY m.created_at DESC
      LIMIT ? OFFSET ?
    `, [roomId, limit, offset]);
    
    res.json(messages.reverse());
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// File upload route
app.post('/api/upload', verifyToken, upload.single('file'), (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded' });
    }
    
    res.json({
      filename: req.file.filename,
      originalName: req.file.originalname,
      size: req.file.size,
      url: `/uploads/${req.file.filename}`
    });
  } catch (error) {
    res.status(500).json({ error: 'File upload failed' });
  }
});

// Socket.IO connection handling
io.on('connection', (socket) => {
  console.log('User connected:', socket.id);
  
  socket.on('join_room', (roomId) => {
    socket.join(roomId);
    console.log(`User joined room: ${roomId}`);
  });
  
  socket.on('send_message', async (data) => {
    try {
      const { roomId, content, type = 'text', fileUrl = null, replyTo = null } = data;
      const token = socket.handshake.auth.token;
      const decoded = jwt.verify(token, JWT_SECRET);
      
      const [result] = await db.execute(
        'INSERT INTO messages (room_id, sender_id, content, type, file_url, reply_to) VALUES (?, ?, ?, ?, ?, ?)',
        [roomId, decoded.userId, content, type, fileUrl, replyTo]
      );
      
      const [messageData] = await db.execute(`
        SELECT m.*, u.username, u.avatar,
               reply_msg.content as reply_content,
               reply_user.username as reply_username
        FROM messages m
        JOIN users u ON m.sender_id = u.id
        LEFT JOIN messages reply_msg ON m.reply_to = reply_msg.id
        LEFT JOIN users reply_user ON reply_msg.sender_id = reply_user.id
        WHERE m.id = ?
      `, [result.insertId]);
      
      io.to(roomId).emit('new_message', messageData[0]);
    } catch (error) {
      console.error('Message send error:', error);
    }
  });
  
  socket.on('typing', (data) => {
    socket.to(data.roomId).emit('user_typing', {
      username: data.username,
      isTyping: data.isTyping
    });
  });
  
  socket.on('disconnect', () => {
    console.log('User disconnected:', socket.id);
  });
});

// Initialize database and start server
initDB().then(() => {
  const PORT = process.env.PORT || 3001;
  server.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
  });
});

module.exports = app;