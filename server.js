// server.js
require('dotenv').config();
const env = require('./src/config/env');
const connectDB = require('./src/config/NoSQLconnection.js');
const app = require('./app.js');




let server;

const startServer = async () => {
    try {
        await connectDB();
        server = app.listen(env.PORT, () => console.log(`Server running on port ${env.PORT}`));
    } catch (err) {
        console.error('Failed to start server:', err);
        process.exit(1);
    }
};

const shutdown = (signal) => {
    console.log(`${signal} received, shutting down`);
    server?.close(async () => {
        await require('mongoose').disconnect();
        await require('./src/config/redis').closeRedis();
        process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref(); // force-exit if connections hang
};
process.on('SIGTERM', shutdown);  // docker stop
process.on('SIGINT', shutdown);   // Ctrl+C

startServer();
