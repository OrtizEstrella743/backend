const express = require('express');
const cors = require('cors');
const mysql = require('mysql2/promise');
const path = require('path');
const bcrypt = require('bcrypt');
const session = require('express-session');
const { body, validationResult } = require('express-validator');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');
const https = require('https'); // Se mantiene el require aunque no se use abajo, por si acaso
const fs = require('fs');
const CryptoJS = require('crypto-js');
const multer = require('multer');

// Constantes de Google Books
const GOOGLE_BOOKS_API_KEY = 'AIzaSyC76ywMwwj50T92Uui9msFOZrpvVN4z7OA';
const GOOGLE_BOOKS_URL = 'https://www.googleapis.com/books/v1/volumes';

const app = express();

// ======================
// Configuración de Multer para uploads
// ======================
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({ 
  storage: storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const filetypes = /jpeg|jpg|png/;
    const mimetype = filetypes.test(file.mimetype);
    const extname = filetypes.test(path.extname(file.originalname).toLowerCase());
    if (mimetype && extname) return cb(null, true);
    cb(new Error('Solo imágenes (JPEG, JPG, PNG)'));
  }
}).single('imagen');

// Crear la carpeta uploads si no existe
if (!fs.existsSync('uploads')) {
  fs.mkdirSync('uploads');
}

// ======================
// Configuración Constante
// ======================
const ENCRYPTION_KEY = "default-secret-key-32-bytes-1234567890";
const JWT_SECRET = "06177160876567451054943720268410";
const SESSION_SECRET = "secreto-de-sesion-32-caracteres-seguro";
const PORT = 3000;

const DB_CONFIG = {
  host: "gateway01.us-east-1.prod.aws.tidbcloud.com",
  user: "4BXX6Z9umw6LCHz.root",
  password: "7wnLhwSOm63pE53f",
  database: "pro_bi",
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,

  ssl: {
    minVersion: 'TLSv1.2',
    rejectUnauthorized: true,
  },
  
  // Para mayor compatibilidad con mysql2
  enableKeepAlive: true,
  keepAliveInitialDelay: 0,
  
  // Configuración de zona horaria
  timezone: 'Z',
  dateStrings: true,
  
  // Configuración de charset
  charset: 'utf8mb4'
};

const EMAIL_CONFIG = {
  service: "gmail",
  auth: {
    user: "ortizestrella743@gmail.com",
    pass: "gbqd ohos tifv cwey"
  }
};

// ======================
// Funciones Auxiliares
// ======================
const encryptData = (data) => {
  if (!data) return null;
  try {
    const normalized = data.toString().toLowerCase().trim();
    return CryptoJS.AES.encrypt(
      normalized,
      CryptoJS.enc.Utf8.parse(ENCRYPTION_KEY),
      {
        mode: CryptoJS.mode.ECB,
        padding: CryptoJS.pad.Pkcs7
      }
    ).toString();
  } catch (error) {
    console.error('Error al encriptar:', error);
    throw new Error('Error en el proceso de encriptación');
  }
};

const decryptData = (ciphertext) => {
  if (!ciphertext) return null;
  try {
    const bytes = CryptoJS.AES.decrypt(ciphertext, ENCRYPTION_KEY);
    const decrypted = bytes.toString(CryptoJS.enc.Utf8);
    if (!decrypted) throw new Error('Resultado de desencriptación vacío');
    return decrypted;
  } catch (error) {
    console.error('Error al desencriptar:', error);
    throw new Error('Error en el proceso de desencriptación');
  }
};

const generateVerificationCode = () => Math.floor(100000 + Math.random() * 900000).toString();

// ======================
// Middlewares Globales
// ======================
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// --- CONFIGURACIÓN DE SESIÓN (AGREGADA) ---
// Es vital para req.session en login y settings
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: false, // false IMPORTANTE porque estamos en HTTP
    httpOnly: true,
    maxAge: 24 * 60 * 60 * 1000 // 24 horas
  }
}));

app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Middleware de autenticación JWT
const authenticateJWT = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (authHeader) {
    const token = authHeader.split(' ')[1];
    
    jwt.verify(token, JWT_SECRET, (err, user) => {
      if (err) {
        return res.sendStatus(403);
      }
      
      req.user = user;
      next();
    });
  } else {
    res.sendStatus(401);
  }
};

// Configuración CORS para HTTP y tu IP
app.use(cors({
  origin: [
    "http://localhost:3000",       // Backend local / Web React
    "http://localhost:8081",       // Frontend React Native (Metro Bundler en PC)
    "http://192.168.1.75:8081",    // Frontend React Native (Metro Bundler vía IP)
    "http://192.168.1.75:3000",    // Peticiones directas a la IP del backend
    "http://10.0.2.2:3000",        // Emulador de Android
    "exp://192.168.1.*:19000",     // Expo
    "exp://192.168.1.*:19001",
    "exp://192.168.1.*:8081"
   ],
  credentials: true,
  methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization", "Accept", "X-Requested-With", "Cookie", "Set-Cookie"]
}));

// Seguridad con Helmet
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      ...helmet.contentSecurityPolicy.getDefaultDirectives(),
      "img-src": [
        "'self'", 
        "data:", 
        "https://images.unsplash.com",
        "https://www.libreralia.com",
        "https://www.rae.es",
        "https://latam.casadellibro.com",
        "https://intothebooksheart.com",
        "https://524499105000-my.sharepoint.com"
      ],
      "script-src": ["'self'"],
      "script-src-attr": ["'none'"],
    },
  },
}));

// Configuración de Base de Datos
const pool = mysql.createPool(DB_CONFIG);

// Configuración de Email
const transporter = nodemailer.createTransport(EMAIL_CONFIG);

const sendVerificationCode = async (email, code) => {
  const mailOptions = {
    from: `"Sistema de Verificación" <${EMAIL_CONFIG.auth.user}>`,
    to: email,
    subject: "Tu Código de Verificación",
    text: `Tu código de verificación es: ${code}`,
    html: `<p>Tu código de verificación es: <strong>${code}</strong></p>`
  };

  try {
    const info = await transporter.sendMail(mailOptions);
    console.log('Correo enviado:', info.messageId);
    return true;
  } catch (error) {
    console.error('Error al enviar correo:', error);
    throw error;
  }
};

// Rutas Estáticas
app.use(express.static(path.join(__dirname, 'public')));
app.use('/CSS', express.static(path.join(__dirname, 'CSS')));
app.use('/JS', express.static(path.join(__dirname, 'JS')));
app.use('/assets', express.static(path.join(__dirname, 'assets')));
app.use('/HTML', express.static(path.join(__dirname, 'HTML')));

// ======================
// Rutas de Vistas (HTML)
// ======================
app.get(['/', '/index.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'index.html'));
});

app.get('/login.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'login.html'));
});

app.get('/register.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'register.html'));
});

app.get('/verify.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'verify.html'));
});

app.get('/settings.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'settings.html'));
});

app.get('/reglibro.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'reglibro.html'));
});

app.get('/catalogo.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'catalogo.html'));
});

app.get('/admin.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'admin.html'));
});

// CORREGIDO: Agregada la barra '/' al inicio
app.get('/privacidad.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'privacidad.html'));
});

app.get('/recovery.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'recovery.html'));
});

app.get('/reset-password.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'HTML', 'reset-password.html'));
});


// ======================
// Endpoints de API
// ======================

// Registro de Usuario
app.post('/registerUser', [
  body('username').trim().notEmpty().withMessage('Nombre de usuario requerido'),
  body('email').isEmail().normalizeEmail().withMessage('Email inválido'),
  body('password').custom((value) => {
    if (value.length < 8) throw new Error('La contraseña debe tener al menos 8 caracteres');
    if (!/[A-Z]/.test(value)) throw new Error('La contraseña debe contener al menos una letra mayúscula');
    if (!/[a-z]/.test(value)) throw new Error('La contraseña debe contener al menos una letra minúscula');
    if (!/[^a-zA-Z0-9]/.test(value)) throw new Error('La contraseña debe contener al menos un carácter especial');
    if (/(\d)\1/.test(value)) throw new Error('La contraseña no puede contener números consecutivos iguales');
    
    const lowerValue = value.toLowerCase();
    for (let i = 0; i < lowerValue.length - 1; i++) {
      const currentChar = lowerValue.charCodeAt(i);
      const nextChar = lowerValue.charCodeAt(i + 1);
      if (currentChar >= 97 && currentChar <= 122 && 
          nextChar >= 97 && nextChar <= 122 &&
          Math.abs(nextChar - currentChar) === 1) {
        throw new Error('La contraseña no puede contener letras consecutivas en el alfabeto');
      }
    }
    return true;
  })
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({
      success: false,
      errors: errors.array()
    });
  }

  const { username, email, password } = req.body;

  try {
    const [userExists] = await pool.query('SELECT id_user FROM usuarios WHERE nombre = ?', [username]);

    if (userExists.length > 0) {
      return res.status(409).json({
        success: false,
        error: 'El nombre de usuario ya existe'
      });
    }

    const encryptedEmail = encryptData(email);
    const [emailExists] = await pool.query('SELECT id_user FROM usuarios WHERE correo = ?', [encryptedEmail]);

    if (emailExists.length > 0) {
      return res.status(409).json({
        success: false,
        error: 'El correo electrónico ya está registrado'
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    await pool.query(
      'INSERT INTO usuarios (nombre, correo, contraseña, rol) VALUES (?, ?, ?, ?)',
      [username, encryptedEmail, hashedPassword, 'user']
    );

    res.json({
      success: true,
      message: 'Usuario registrado exitosamente'
    });

  } catch (error) {
    console.error('Error en registro:', error);
    res.status(500).json({
      success: false,
      error: 'Error interno del servidor',
      details: error.message
    });
  }
});

// Inicio de Sesión
app.post('/loginUser', [
  body('email').isEmail().normalizeEmail(),
  body('password').notEmpty()
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
  }

  const { email, password } = req.body;

  try {
      const encryptedEmail = encryptData(email.toLowerCase().trim());
      const [users] = await pool.query(
          'SELECT id_user, nombre, correo, contraseña, rol FROM usuarios WHERE correo = ?', 
          [encryptedEmail]
      );

      if (users.length === 0) {
          return res.status(401).json({
              success: false,
              error: 'Credenciales inválidas'
          });
      }

      const user = users[0];
      const validPassword = await bcrypt.compare(password, user.contraseña);
      if (!validPassword) {
          return res.status(401).json({
              success: false,
              error: 'Credenciales inválidas'
          });
      }

      const verificationCode = generateVerificationCode();
      
      try {
          await transporter.sendMail({
              from: `"Sistema de Verificación" <${EMAIL_CONFIG.auth.user}>`,
              to: email,
              subject: "Tu Código de Verificación",
              html: `<p>Tu código es: <strong>${verificationCode}</strong></p>`
          });
      } catch (emailError) {
          console.error('Error al enviar correo:', emailError);
          return res.status(500).json({
              success: false,
              error: 'Error al enviar el código'
          });
      }

      const token = jwt.sign(
          {
              userId: user.id_user,
              email: email,
              role: user.rol,
              verificationCode: verificationCode
          },
          JWT_SECRET,
          { expiresIn: '15m' }
      );

      // Guardar en sesión también por si se usa en web
      req.session.userId = user.id_user;
      req.session.email = email;

      res.json({
          success: true,
          message: 'Código enviado',
          token: token
      });

  } catch (error) {
      console.error('Error en login:', error);
      res.status(500).json({
          success: false,
          error: 'Error interno del servidor'
      });
  }
});

// Verificación de Código
app.post('/verifyCode', [
  body('code').notEmpty().isLength({ min: 6, max: 6 }).isNumeric()
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
  }

  const { code } = req.body;
  const token = req.headers.authorization?.split(' ')[1];

  if (!token) {
      return res.status(401).json({ error: 'Token no proporcionado' });
  }

  try {
      const decoded = jwt.verify(token, JWT_SECRET);
      
      if (code !== decoded.verificationCode) {
          return res.status(401).json({ 
              success: false,
              error: 'Código de verificación incorrecto' 
          });
      }

      const accessToken = jwt.sign(
          {
              userId: decoded.userId,
              email: decoded.email,
              role: decoded.role
          },
          JWT_SECRET,
          { expiresIn: '24h' }
      );

      const [user] = await pool.query(
          'SELECT id_user, nombre, rol FROM usuarios WHERE id_user = ?',
          [decoded.userId]
      );

      if (!user.length) {
          return res.status(404).json({ error: 'Usuario no encontrado' });
      }

      res.json({
          success: true,
          message: 'Verificación exitosa',
          token: accessToken,
          user: {
              id: user[0].id_user,
              name: user[0].nombre,
              email: decoded.email,
              role: user[0].rol
          }
      });

  } catch (error) {
      if (error.name === 'JsonWebTokenError') {
          return res.status(401).json({ 
              success: false,
              error: 'Token inválido o expirado' 
          });
      }
      console.error('Error en verifyCode:', error);
      res.status(500).json({ 
          success: false,
          error: 'Error interno del servidor' 
      });
  }
});

// Ruta para recuperación de contraseña
app.post('/recoverPassword', [
    body('email').isEmail().normalizeEmail()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const { email } = req.body;

    try {
        const encryptedEmail = encryptData(email.toLowerCase().trim());
        const [users] = await pool.query(
            'SELECT id_user, nombre FROM usuarios WHERE correo = ?', 
            [encryptedEmail]
        );

        if (users.length === 0) {
            return res.status(404).json({
                success: false,
                error: 'No existe una cuenta con este correo electrónico'
            });
        }

        const user = users[0];
        const token = jwt.sign(
            {
                userId: user.id_user,
                email: email,
                action: 'password_reset'
            },
            JWT_SECRET,
            { expiresIn: '1h' }
        );
        
        // Ajustado para HTTP local
        const resetLink = `http://localhost:3000/reset-password.html?token=${token}`;
        
        await transporter.sendMail({
            from: `"Soporte Biblioteca Digital" <${EMAIL_CONFIG.auth.user}>`,
            to: email,
            subject: "Restablecer tu contraseña",
            html: `
                <p>Hola ${user.nombre},</p>
                <p>Hemos recibido una solicitud para restablecer la contraseña de tu cuenta.</p>
                <p>Por favor haz clic en el siguiente enlace para continuar:</p>
                <a href="${resetLink}">${resetLink}</a>
                <p>Si no solicitaste este cambio, puedes ignorar este mensaje.</p>
                <p>El enlace expirará en 1 hora.</p>
            `
        });

        res.json({
            success: true,
            message: 'Se han enviado instrucciones a tu correo electrónico'
        });

    } catch (error) {
        console.error('Error en recuperación:', error);
        res.status(500).json({
            success: false,
            error: 'Error interno del servidor'
        });
    }
});

// Ruta para restablecer contraseña
app.post('/resetPassword', [
    body('newPassword').isLength({ min: 8 })
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const token = req.headers.authorization?.split(' ')[1];
    const { newPassword } = req.body;

    if (!token) {
        return res.status(401).json({ error: 'Token no proporcionado' });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        
        if (decoded.action !== 'password_reset') {
            return res.status(401).json({ 
                success: false,
                error: 'Token inválido para esta acción' 
            });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 10);
        await pool.query(
            'UPDATE usuarios SET contraseña = ? WHERE id_user = ?',
            [hashedPassword, decoded.userId]
        );

        res.json({
            success: true,
            message: 'Contraseña actualizada correctamente'
        });

    } catch (error) {
        if (error.name === 'JsonWebTokenError') {
            return res.status(401).json({ 
                success: false,
                error: 'Token inválido o expirado' 
            });
        }
        console.error('Error al restablecer contraseña:', error);
        res.status(500).json({ 
            success: false,
            error: 'Error interno del servidor' 
        });
    }
});

// Obtener configuración del usuario
app.get('/getUserSettings', async (req, res) => {
  try {
    if (!req.session.userId) {
      return res.status(401).json({
        success: false,
        error: 'No autorizado. Por favor inicie sesión.'
      });
    }
    const [rows] = await pool.query(
      'SELECT id_user, nombre, correo, rol, mfa_enabled as mfaEnabled FROM usuarios WHERE id_user = ?',
      [req.session.userId]
    );

    if (rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Usuario no encontrado'
      });
    }

    const user = rows[0];
    const decryptedEmail = decryptData(user.correo);
    
    res.json({
      success: true,
      user: {
        id: user.id_user,
        name: user.nombre,
        email: decryptedEmail,
        role: user.rol,
        mfaEnabled: Boolean(user.mfaEnabled)
      }
    });

  } catch (error) {
    console.error('Error al obtener configuración:', error);
    res.status(500).json({
      success: false,
      error: 'Error interno del servidor'
    });
  }
});

// Generar código de verificación para cambios
app.post('/generateVerificationCode', async (req, res) => {
  try {
    if (!req.session.userId || !req.session.email) {
      return res.status(401).json({
        success: false,
        error: 'Sesión no válida'
      });
    }

    const verificationCode = generateVerificationCode();
    await sendVerificationCode(req.session.email, verificationCode);
    
    req.session.verificationCode = verificationCode;

    res.json({
      success: true,
      message: 'Código de verificación enviado'
    });

  } catch (error) {
    console.error('Error al generar código:', error);
    res.status(500).json({
      success: false,
      error: 'Error al enviar código de verificación'
    });
  }
});

// Guardar configuración del usuario
app.post('/saveSettings', [
  body('oldPassword').optional(),
  body('newPassword').optional().isLength({ min: 8 }),
  body('mfaEnabled').optional().isBoolean(),
  body('nombre').optional().trim().isLength({ min: 2 }),
  body('code').optional().isLength({ min: 6, max: 6 })
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ 
      success: false,
      error: 'Validación fallida',
      details: errors.array() 
    });
  }

  try {
    if (!req.session.userId) {
      return res.status(401).json({
        success: false,
        error: 'No autorizado - ID de usuario no encontrado'
      });
    }

    const { nombre, oldPassword, newPassword, mfaEnabled, code } = req.body;
    const updates = {};
    const necesitaVerificacion = oldPassword || newPassword || mfaEnabled;

    if (necesitaVerificacion) {
      if (!code || code !== req.session.verificationCode) {
        return res.status(401).json({
          success: false,
          error: 'Código de verificación inválido'
        });
      }
    }

    if (newPassword) {
      const [user] = await pool.query(
        'SELECT contraseña FROM usuarios WHERE id_user = ?',
        [req.session.userId]
      );
      
      if (!user.length) {
        return res.status(404).json({
          success: false,
          error: 'Usuario no encontrado'
        });
      }

      const contraseñaValida = await bcrypt.compare(oldPassword, user[0].contraseña);
      if (!contraseñaValida) {
        return res.status(401).json({
          success: false,
          error: 'La contraseña actual es incorrecta'
        });
      }

      updates.contraseña = await bcrypt.hash(newPassword, 10);
    }

    if (nombre) updates.nombre = nombre;
    if (typeof mfaEnabled !== 'undefined') updates.mfa_enabled = mfaEnabled;

    if (Object.keys(updates).length > 0) {
      await pool.query(
        'UPDATE usuarios SET ? WHERE id_user = ?',
        [updates, req.session.userId]
      );
    }

    if (necesitaVerificacion) {
      req.session.verificationCode = null;
    }

    res.json({
      success: true,
      message: 'Configuración actualizada correctamente'
    });

  } catch (error) {
    console.error('Error en saveSettings:', error);
    res.status(500).json({
      success: false,
      error: 'Error interno del servidor',
      message: error.message
    });
  }
});

// Obtener información de un usuario específico
app.get('/user/:id', async (req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT id_user, nombre, correo, rol FROM usuarios WHERE id_user = ?',
      [req.params.id]
    );

    if (rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Usuario no encontrado'
      });
    }

    const user = {
      ...rows[0],
      correo: decryptData(rows[0].correo)
    };

    res.json({
      success: true,
      user
    });
  } catch (error) {
    console.error('Error al obtener usuario:', error);
    res.status(500).json({
      success: false,
      error: 'Error interno del servidor'
    });
  }
});

app.get('/buscarGoogleBooks', async (req, res) => {
  try {
    const { query } = req.query;
    if (!query) {
      return res.status(400).json({ error: 'Parámetro de búsqueda requerido' });
    }

    const response = await fetch(`${GOOGLE_BOOKS_URL}?q=${encodeURIComponent(query)}&key=${GOOGLE_BOOKS_API_KEY}&maxResults=20`);
    const data = await response.json();

    // Mapear resultados a formato consistente
    const libros = data.items ? data.items.map(item => ({
      id: item.id,
      nombre: item.volumeInfo?.title || 'Sin título',
      autor: item.volumeInfo?.authors?.join(', ') || 'Autor desconocido',
      genero: item.volumeInfo?.categories?.join(', ') || 'Sin género',
      descripcion: item.volumeInfo?.description || 'Sin descripción',
      url: item.volumeInfo?.infoLink,
      imagen: item.volumeInfo?.imageLinks?.thumbnail || '/assets/default-book.jpg',
      origen: 'google' // Identificador de origen
    })) : [];

    res.json(libros);
  } catch (error) {
    console.error('Error en búsqueda Google Books:', error);
    res.status(500).json({ error: 'Error al buscar en Google Books' });
  }
});

// Endpoint para búsqueda combinada
app.get('/buscarLibrosCombinados', async (req, res) => {
  try {
    const { query } = req.query;
    if (!query) {
      return res.status(400).json({ error: 'Parámetro de búsqueda requerido' });
    }

    // Búsqueda local
    const [localResults] = await pool.query(
      `SELECT id_libro as id, nombre, autor, género as genero, 
      descripción as descripcion, url, imagen 
      FROM libros 
      WHERE nombre LIKE ? OR autor LIKE ?`,
      [`%${query}%`, `%${query}%`]
    );

    // Búsqueda Google Books
    const googleResponse = await fetch(`${GOOGLE_BOOKS_URL}?q=${encodeURIComponent(query)}&key=${GOOGLE_BOOKS_API_KEY}&maxResults=10`);
    const googleData = await googleResponse.json();

    const googleResults = googleData.items ? googleData.items.map(item => ({
      id: item.id,
      nombre: item.volumeInfo?.title || 'Sin título',
      autor: item.volumeInfo?.authors?.join(', ') || 'Autor desconocido',
      genero: item.volumeInfo?.categories?.join(', ') || 'Sin género',
      descripcion: item.volumeInfo?.description || 'Sin descripción',
      url: item.volumeInfo?.infoLink,
      imagen: item.volumeInfo?.imageLinks?.thumbnail || '/assets/default-book.jpg',
      origen: 'google'
    })) : [];

    // Combinar resultados (local primero)
    const combinedResults = [
      ...localResults.map(libro => ({ ...libro, origen: 'local' })),
      ...googleResults
    ];

    res.json(combinedResults);
  } catch (error) {
    console.error('Error en búsqueda combinada:', error);
    res.status(500).json({ error: 'Error en búsqueda combinada' });
  }
});

// Endpoint para búsqueda local
app.get('/obtenerLibrosPorBusqueda', async (req, res) => {
  try {
    const { query } = req.query;
    if (!query) {
      return res.status(400).json({ error: 'Parámetro de búsqueda requerido' });
    }

    const [libros] = await pool.query(
      `SELECT id_libro as id, nombre, autor, género as genero, 
      descripción as descripcion, url, imagen 
      FROM libros 
      WHERE nombre LIKE ? OR autor LIKE ?`,
      [`%${query}%`, `%${query}%`]
    );
 // Procesar imágenes para asegurar compatibilidad
    const librosConImagenes = libros.map(libro => {
      let imagenData = '/assets/default-book.jpg';
      
      if (libro.imagen && Buffer.isBuffer(libro.imagen)) {
        // Si es un buffer (imagen binaria en DB)
        imagenData = `data:image/jpeg;base64,${libro.imagen.toString('base64')}`;
      } else if (libro.imagen && typeof libro.imagen === 'string') {
        // Si es una ruta o URL
        imagenData = libro.imagen.startsWith('http') ? libro.imagen : `/uploads/${libro.imagen}`;
      }
      
      return {
        ...libro,
        imagen: imagenData,
        origen: 'local'
      };
    });

    res.json(librosConImagenes);
  } catch (error) {
    console.error('Error en búsqueda local:', error);
    res.status(500).json({ error: 'Error en búsqueda local' });
  }
});

// Obtener conteo total y por categoría
app.get('/api/libros/estadisticas', async (req, res) => {
  try {
    const [total] = await pool.query('SELECT COUNT(*) as total FROM libros');
    const [categorias] = await pool.query(`
      SELECT genero, COUNT(*) as cantidad 
      FROM libros 
      GROUP BY genero
      ORDER BY cantidad DESC
    `);
    
    res.json({
      total: total[0].total,
      categorias
    });
  } catch (error) {
    res.status(500).json({ error: 'Error al obtener estadísticas' });
  }
});

// Obtener libros por categoría
app.get('/api/libros/categoria/:genero', async (req, res) => {
  const { genero } = req.params;
  const [libros] = await pool.query(`
    SELECT * FROM libros 
    WHERE genero = ?
    ORDER BY nombre
  `, [genero]);
  
  res.json(libros);
});

// Obtener conteo total de libros
app.get('/api/libros/total', async (req, res) => {
  const [result] = await pool.query('SELECT COUNT(*) as total FROM libros');
  res.json({ total: result[0].total });
});

// Obtener conteo por categoría
app.get('/api/libros/por-categoria', async (req, res) => {
  const [categorias] = await pool.query(`
    SELECT género as categoria, COUNT(*) as cantidad 
    FROM libros 
    GROUP BY género
    ORDER BY cantidad DESC
  `);
  res.json(categorias);
});

// Actualizar perfil básico (nombre o email)
app.put('/user/:id', [
  body('nombre').optional().trim(),
  body('email').optional().isEmail()
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { nombre, email } = req.body;
  const updates = {};
  if (nombre) updates.nombre = nombre;
  if (email) updates.correo = encryptData(email);

  try {
    if (Object.keys(updates).length > 0) {
      await pool.query(
        'UPDATE usuarios SET ? WHERE id_user = ?',
        [updates, req.params.id]
      );
    }

    res.json({
      success: true,
      message: 'Perfil actualizado exitosamente'
    });
  } catch (error) {
    console.error('Error al actualizar perfil:', error);
    res.status(500).json({
      success: false,
      error: 'Error interno del servidor'
    });
  }
});

// ======================
// Rutas de API - Autenticación 2FA
// ======================

// Generar secreto 2FA y QR
app.get('/2fa/generate', (req, res) => {
  const secret = speakeasy.generateSecret({
    length: 20,
    name: `Aplicación (${req.query.email || 'usuario'})`
  });

  qrcode.toDataURL(secret.otpauth_url, (err, data_url) => {
    if (err) {
      return res.status(500).json({
        success: false,
        error: 'Error al generar QR'
      });
    }

    res.json({
      success: true,
      secret: secret.base32,
      qrCode: data_url
    });
  });
});

// Verificar código 2FA
app.post('/2fa/verify', (req, res) => {
  const { secret, token } = req.body;

  const verified = speakeasy.totp.verify({
    secret,
    encoding: 'base32',
    token,
    window: 1
  });

  if (verified) {
    res.json({
      success: true,
      message: 'Autenticación exitosa'
    });
  } else {
    res.status(401).json({
      success: false,
      error: 'Código inválido'
    });
  }
});

// Middleware para verificar sesión
const verificarSesion = async (req, res, next) => {
  const userId = req.headers['user-id'] || req.params.userId;
  
  if (!userId) {
      return res.status(401).json({ error: 'No autorizado' });
  }

  try {
      const [rows] = await pool.query(
          'SELECT id_user FROM usuarios WHERE id_user = ?',
          [userId]
      );

      if (rows.length === 0) {
          return res.status(401).json({ error: 'Usuario no válido' });
      }

      next();
  } catch (error) {
      console.error('Error al verificar sesión:', error);
      res.status(500).json({ error: 'Error al verificar sesión' });
  }
};

// Ruta para verificar si un usuario es administrador
app.get('/verificarAdmin/:userId', authenticateJWT, async (req, res) => {
  try {
      const userId = req.params.userId;
      
      // Consulta a la base de datos
      const [rows] = await pool.query(
          'SELECT rol FROM usuarios WHERE id_user = ?',
          [userId]
      );

      if (rows.length === 0) {
          return res.status(404).json({
              esAdmin: false,
              mensaje: 'Usuario no encontrado'
          });
      }

      const esAdmin = rows[0].rol === 'Adm'; // Asegúrate que coincide con tu DB
      
      res.json({
          esAdmin,
          mensaje: esAdmin ? 'Usuario es administrador' : 'Usuario no es administrador'
      });

  } catch (error) {
      console.error('Error al verificar admin:', error);
      res.status(500).json({
          esAdmin: false,
          mensaje: 'Error al verificar permisos'
      });
  }
});

app.get('/checkAdminSession', authenticateJWT, async (req, res) => {
  try {
    console.log('Verificando sesión admin para usuario:', req.user.userId);
    console.log('Rol del usuario en token:', req.user.role);
    
    // Verificar en la base de datos el rol actual
    const [rows] = await pool.query(
      'SELECT rol FROM usuarios WHERE id_user = ?',
      [req.user.userId]
    );

    if (rows.length === 0) {
      return res.status(404).json({
        isAdmin: false,
        message: 'Usuario no encontrado'
      });
    }

    const userRole = rows[0].rol;
    const isAdmin = userRole === 'Adm';
    
    console.log('Rol en BD:', userRole, 'Es Admin:', isAdmin);
    
    res.json({
      isAdmin,
      message: isAdmin ? 'Usuario es administrador' : 'Usuario no es administrador',
      currentRole: userRole
    });
  } catch (error) {
    console.error('Error al verificar sesión:', error);
    res.status(500).json({
      isAdmin: false,
      message: 'Error al verificar sesión'
    });
  }
});

// Ruta para registrar un nuevo libro (solo admin) con soporte para FormData
app.post('/registrarLibro', authenticateJWT, async (req, res) => {
  // Procesar manualmente el FormData
  upload(req, res, async (err) => {
    if (err) {
      return res.status(400).json({
        success: false,
        error: err.message
      });
    }

    // Validación manual de campos requeridos
    const errors = [];
    if (!req.body.nombre) errors.push({ msg: 'Nombre es requerido', param: 'nombre' });
    if (!req.body.autor) errors.push({ msg: 'Autor es requerido', param: 'autor' });
    if (!req.body.genero) errors.push({ msg: 'Género es requerido', param: 'genero' });

    if (errors.length > 0) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).json({
        success: false,
        errors: errors
      });
    }

    try {
      const libroData = {
        nombre: req.body.nombre,
        autor: req.body.autor,
        género: req.body.genero,
        descripción: req.body.descripcion || null,
        url: req.body.url || null,
        imagen: req.file ? fs.readFileSync(req.file.path) : null
      };

      const [result] = await pool.query('INSERT INTO libros SET ?', libroData);
      
      if (req.file) fs.unlinkSync(req.file.path);

      res.json({
        success: true,
        message: 'Libro registrado exitosamente',
        libroId: result.insertId
      });

    } catch (error) {
      if (req.file) fs.unlinkSync(req.file.path);
      res.status(500).json({
        success: false,
        error: error.message
      });
    }
  });
});

// Ruta para obtener todos los libros
app.get('/obtenerLibros', async (req, res) => {
  try {
    const [libros] = await pool.query('SELECT * FROM libros');
    
    // Convertir imágenes binarias a URLs base64 si es necesario
    const librosConImagenes = libros.map(libro => {
      if (libro.imagen && Buffer.isBuffer(libro.imagen)) {
        return {
          ...libro,
          imagen: `data:image/jpeg;base64,${libro.imagen.toString('base64')}`
        };
      }
      return libro;
    });
    
    res.json(librosConImagenes);
  } catch (error) {
    console.error('Error al obtener libros:', error);
    res.status(500).json({ error: 'Error al obtener libros' });
  }
});

// Ruta para obtener libros por género
app.get('/obtenerLibrosPorGenero', async (req, res) => {
  try {
    const genero = req.query.genero;
    
    // Validar que el género esté presente
    if (!genero) {
      return res.status(400).json({ error: 'Parámetro género es requerido' });
    }

    // Consulta segura con parámetros
    const [libros] = await pool.query(
      "SELECT id_libro, nombre, autor, género as genero, descripción as descripcion, url, imagen FROM libros WHERE género = ?", 
      [genero]
    );

    // Convertir imágenes binarias a base64 si es necesario
    const librosConImagenes = libros.map(libro => {
      if (libro.imagen && Buffer.isBuffer(libro.imagen)) {
        return {
          ...libro,
          imagen: `data:image/jpeg;base64,${libro.imagen.toString('base64')}`
        };
      }
      return libro;
    });

    res.json(librosConImagenes);
  } catch (error) {
    console.error('Error al obtener libros por género:', error);
    res.status(500).json({ 
      error: 'Error al obtener libros por género',
      details: process.env.NODE_ENV === 'development' ? error.message : null
    });
  }
});

// Obtener todos los usuarios (solo admin)
app.get('/obtenerTodosUsuarios', authenticateJWT, async (req, res) => {
  try {
    // Verificación mejorada de admin
    const [adminCheck] = await pool.query(
      'SELECT rol FROM usuarios WHERE id_user = ? AND estado = "activo"',
      [req.user.userId]
    );

    if (!adminCheck.length || adminCheck[0].rol !== 'Adm') {
      return res.status(403).json({
        success: false,
        error: 'Acceso denegado: Se requieren privilegios de administrador'
      });
    }

    // Obtener usuarios manteniendo los datos encriptados
    const [usuarios] = await pool.query(`
      SELECT 
        id_user AS id, 
        nombre, 
        correo, 
        rol, 
        estado, 
        mfa_enabled AS mfaEnabled
      FROM usuarios
      ORDER BY id_user DESC
    `);

    res.json({
      success: true,
      users: usuarios  // Cambiamos a "users" para consistencia
    });
  } catch (error) {
    console.error('Error en /obtenerTodosUsuarios:', error);
    res.status(500).json({
      success: false,
      error: 'Error interno del servidor'
    });
  }
});

// Actualizar usuario
app.post('/actualizarUsuario', authenticateJWT, [
    body('id_user').isInt(),
    body('nombre').trim().notEmpty(),
    body('email').isEmail().normalizeEmail(),
    body('rol').isIn(['User', 'Adm']),
    body('estado').isIn(['activo', 'inactivo']),
    body('mfa_enabled').isBoolean()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        if (req.user.role !== 'Adm') {
            return res.status(403).json({
                success: false,
                error: 'Se requieren permisos de administrador'
            });
        }

        const { id_user, nombre, email, rol, estado, mfa_enabled } = req.body;
        const encryptedEmail = encryptData(email);

        await pool.query(`
            UPDATE usuarios 
            SET nombre = ?, correo = ?, rol = ?, estado = ?, mfa_enabled = ?
            WHERE id_user = ?
        `, [nombre, encryptedEmail, rol, estado, mfa_enabled, id_user]);

        res.json({
            success: true,
            message: 'Usuario actualizado correctamente'
        });
    } catch (error) {
        console.error('Error al actualizar usuario:', error);
        res.status(500).json({
            success: false,
            error: 'Error al actualizar el usuario'
        });
    }
});

// Cambiar estado de usuario
app.post('/cambiarEstadoUsuario', authenticateJWT, [
    body('id_user').isInt(),
    body('estado').isIn(['activo', 'inactivo'])
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        if (req.user.role !== 'Adm') {
            return res.status(403).json({
                success: false,
                error: 'Se requieren permisos de administrador'
            });
        }

        const { id_user, estado } = req.body;

        await pool.query(`
            UPDATE usuarios 
            SET estado = ?
            WHERE id_user = ?
        `, [estado, id_user]);

        res.json({
            success: true,
            message: `Usuario ${estado === 'activo' ? 'activado' : 'desactivado'} correctamente`
        });
    } catch (error) {
        console.error('Error al cambiar estado de usuario:', error);
        res.status(500).json({
            success: false,
            error: 'Error al cambiar el estado del usuario'
        });
    }
});

app.use((err, req, res, next) => {
  console.error('Error no manejado:', err);
  res.status(500).json({
    success: false,
    error: 'Error interno del servidor',
    details: err.message
  });
});

// ======================
// Iniciar Servidor HTTP (Puerto 3000)
// ======================
app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 Servidor HTTP corriendo en http://localhost:${PORT}`);
  console.log(`📡 Accesible en tu red: http://192.168.1.75:${PORT}`);
  
  pool.getConnection()
    .then(conn => {
      console.log('✅ Conexión a BD establecida');
      conn.release();
    })
    .catch(err => {
      console.error('❌ Error al conectar con la BD:', err.message);
    });
});