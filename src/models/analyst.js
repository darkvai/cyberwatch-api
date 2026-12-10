const mongoose = require('mongoose');
const Schema = mongoose.Schema;

const analystSchema = new Schema(
    {
        name: {
            type: String,
            required: true,
        },
        username: {
            type: String,
            required: true,
            unique: true,
        },
        password: {
            type: String,
            required: true,
            select: false, //Avoid sensitve info leak when querying;
        },
        role: {
            type: String,
            enum: ['L1', 'L2', 'L3'],
            default: 'L1',
        },
    },
    {
        timestamps: true,
    }
);

module.exports = mongoose.model('Analyst', analystSchema);
