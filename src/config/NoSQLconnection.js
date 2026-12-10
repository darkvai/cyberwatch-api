const env = require('./env.js');
const mongoose = require('mongoose');

const connectDB = async () => {
    const mongoURI = env.MONGO_URI;
    try {
        await mongoose.connect(mongoURI);
        console.log(`Connected to MongoDB at ...`);
        mongoose.set('sanitizeFilter', true);
    } catch (err) {
        console.error('Could not connect to MongoDB...', err);
        process.exit(1); // Stop the app if DB connection fails
    }
};

module.exports = connectDB;
