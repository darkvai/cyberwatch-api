const express = require('express');
const path = require('path');
const publicUsers = express.Router();
const {requireAuth,requireRole} = require('../middleware/authMiddleware.js');
const {login_post} = require('../controllers/authController.js');
const {createAnalyst} = require('../controllers/analystController.js');
const { RedisStore } = require('rate-limit-redis');
const { redis } = require('../config/redis');
const rateLimit = require('express-rate-limit');


const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  limit: 5,
  message: { error: 'Too many login attempts from this IP, please try again after 15 minutes' },
  standardHeaders: true,
  legacyHeaders: false,
  passOnStoreError: false,
  skip: () => process.env.NODE_ENV === 'test' && process.env.TEST_RATE_LIMIT !== 'true',
  store: new RedisStore({
    prefix: 'cw:rl:login:',
    sendCommand: (command, ...args) => redis.call(command, ...args),
  }),
});




publicUsers.post('/login',loginLimiter ,login_post);
publicUsers.post('/register',createAnalyst);

publicUsers.get('/logout',(req,res)=>{
    res.clearCookie('jwt'); 
    res.redirect('/');
});

// === PROTECTED ROUTES (Cookie Required) ===


publicUsers.get('/me',requireAuth,(req,res)=>{
    // We update this to use the JWT payload attached by the middleware
    res.json({logged_in: true, user: req.analyst });
});

module.exports = publicUsers;