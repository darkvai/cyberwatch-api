require('dotenv').config();
require('../src/config/env');
const mongoose = require('mongoose');
const connectDB = require('../src/config/NoSQLconnection');
const { provisionAnalyst } = require('../src/services/analystService');

(async () => {
    const { SEED_ADMIN_USERNAME: username, SEED_ADMIN_PASSWORD: password } = process.env;
    if (!username || !password) throw new Error('Set SEED_ADMIN_USERNAME and SEED_ADMIN_PASSWORD');

    await connectDB();
    try {
        await provisionAnalyst({ name: 'Bootstrap Admin', username, password, role: 'L3' });
        console.log(`L3 admin "${username}" created`);
    } catch (err) {
        if (err.code !== 11000) throw err;
        console.log(`"${username}" already exists, skipping`);
    } finally {
        await mongoose.disconnect();
    }
})().catch((e) => {
    console.error(e.message);
    process.exit(1);
});
