// server.js
require('dotenv').config();
const env = require('./src/config/env');
const connectDB = require('./src/config/NoSQLconnection.js');
const app = require('./app.js');





let server;

const startServer = async () => {
    try {
        connectDB().then(() => {
        server = app.listen(env.PORT, () => console.log(`Server running on port ${env.PORT}`));
        });
    } catch (err) {
        console.error('Failed to start server:', err);
        process.exit(1);
    }
};

startServer();
