const crypto = require('crypto');
const {verifyApiKey} = require('../services/apiKeyService');

exports.requireApiKey = async (req, res, next) => {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Unauthorized: Invalid or missing API Key.' });
    }

    const rawKey = authHeader.split(' ')[1];
    if (!rawKey) {
        return res.status(401).json({ error: 'Unauthorized: Invalid or missing API Key.' });
    }

    try {
                

        const validKey = await verifyApiKey(rawKey);
        if (!validKey) {
            return res.status(401).json({ error: 'Unauthorized: Invalid or missing API Key.' });
        }

        req.apiConsumer = {
            id: validKey._id,
            name: validKey.consumer_name,
            scopes: validKey.scopes
        };

        next();
    } catch (error) {
        console.error('API Key Validation Error:', error);
        res.status(500).json({ error: 'Internal Server Error' });
    }
};