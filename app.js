const express = require('express');
const cors = require('cors');
const parser = require('cookie-parser');
const mongoose = require('mongoose');
mongoose.set('sanitizeFilter', true);
const app = express();

const incidentRouter = require('./src/routes/incidentRouter.js');
const usersRouter = require('./src/routes/usersRouter.js');
const logsRouter = require('./src/routes/logsRouter.js');
const adminRouter = require('./src/routes/admin.js');
const assetRouter = require('./src/routes/assetRouter.js');
const healthRouter = require('./src/routes/health.js');
//middleware

const swaggerUi = require('swagger-ui-express');
const swaggerSpec = require('./src/config/swagger');

app.use('/', healthRouter);
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerSpec, { explorer: true }));
app.get('/api-docs.json', (req, res) => res.json(swaggerSpec));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(
    cors({
        origin: process.env.ORIGIN, // WARNING: Change this to match your frontend's actual URL!
        credentials: true, // THIS is the magic key that allows cookies to pass
    })
);
app.use(parser());

const { csrfProtection, generateCsrfToken } = require('./src/middleware/csrf');
app.get('/v1/cyberwatch/csrf-token', (req, res) => {
    const csrfToken = generateCsrfToken(req, res);
    res.status(200).json({ csrfToken });
});

app.use(csrfProtection);

app.use('/v1/cyberwatch/assets', assetRouter);
app.use('/v1/cyberwatch/logs', logsRouter);
app.use('/v1/cyberwatch/incidents', incidentRouter);
app.use('/v1/cyberwatch', usersRouter);
app.use('/v1/cyberwatch/admin', adminRouter);

//Catch all route
app.all('/{*splat}', (req, res) => {
    res.status(404).json({ error: 'Route not found' });
});

module.exports = app;
