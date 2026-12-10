const Analyst = require('../models/analyst');
const bcrypt = require('bcrypt');

// src/services/analystService.js
exports.provisionAnalyst = async ({ name, username, password, role = 'L1' }) => {
    const salt = await bcrypt.genSalt(10);
    const hashed = await bcrypt.hash(password, salt);
    return Analyst.create({ name, username, password: hashed, role });
};

exports.getAllAnalysts = async () => {
    return await Analyst.find();
};
