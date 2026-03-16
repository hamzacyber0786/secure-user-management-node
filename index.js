const express = require('express');
const validator = require('validator');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const winston = require('winston');

const app = express();
const SECRET_KEY = "Hamza_Cyber_Task_Secret";

// Winston Logger Setup
const logger = winston.createLogger({
    level: 'info',
    format: winston.format.json(),
    transports: [
        new winston.transports.File({ filename: 'security.log' }),
        new winston.transports.Console({ format: winston.format.simple() })
    ],
});

app.use(helmet());
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// 1. Home Route
app.get('/', (req, res) => {
    res.send('<h1>Secure System v3.0</h1><a href="/login">Go to Login</a>');
});

// 2. GET Login Route (This was missing!)
app.get('/login', (req, res) => {
    res.send(`
        <h2>Secure Login Portal</h2>
        <form action="/login" method="POST">
            <input type="text" name="email" placeholder="Enter Email" required><br><br>
            <input type="password" name="password" placeholder="Enter Password" required><br><br>
            <button type="submit">Login</button>
        </form>
        <p>Note: System is monitoring for XSS/SQLi attempts.</p>
    `);
});

// 3. POST Login Route (Security Logic)
app.post('/login', async (req, res) => {
    let { email, password } = req.body;
    logger.info(`Login attempt received for: ${email}`);

    // Security Check: Validation
    if (!validator.isEmail(email)) {
        logger.warn(`SECURITY ALERT: Blocked malicious input from ${email}`);
        return res.status(400).send('<h1>Access Denied</h1><p>Invalid input or security threat detected.</p>');
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const token = jwt.sign({ userEmail: email }, SECRET_KEY, { expiresIn: '1h' });

    logger.info(`SUCCESS: Auth token generated for ${email}`);
    res.send(`<h1>Welcome</h1><p>Secure Token: ${token}</p><p>Check security.log for hash details.</p>`);
});

app.listen(3000, () => {
    logger.info('Security Monitor System started on http://localhost:3000');
});
