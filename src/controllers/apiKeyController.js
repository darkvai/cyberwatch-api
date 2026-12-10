const apiKeyService = require('../services/apiKeyService');
const ApiKey = require('../models/ApiKey');

// POST /api/v1/admin/api-keys
exports.createKey = async (req, res) => {
    try {
        const { consumer_name } = req.body;
        const keyData = await apiKeyService.generateApiKey(consumer_name);

        // The ONLY time the raw key is ever shown
        res.status(201).json({
            message: 'Store this key securely. It will never be shown again.',
            id: keyData.id,
            key: keyData.rawKey,
            prefix: keyData.keyPrefix,
            consumer: keyData.consumerName,
        });
    } catch (error) {
        console.error('[apiKey.generate]', error);
        res.status(500).json({ error: 'Failed to generate key.' });
    }
};

// GET /api/v1/admin/api-keys
exports.listKeys = async (req, res) => {
    try {
        // Return only metadata - never the hashes, never the raw keys
        const keys = await ApiKey.find({ revoked_at: null }).select(
            'key_prefix consumer_name scopes createdAt'
        );
        res.status(200).json(keys);
    } catch (error) {
        console.error('[apiKey.generate]', error);
        res.status(500).json({ error: 'Failed to generate key.' });
    }
};

// DELETE /v1/cyberwatch/admin/api-keys/:id
exports.revokeKey = async (req, res) => {
    try {
        const revoked = await apiKeyService.revokeApiKey(req.params.id);
        if (!revoked) {
            return res.status(404).json({ error: 'API key not found.' });
        }
        res.status(200).json({
            message: 'API key revoked and evicted from cache.',
            id: revoked._id,
            prefix: revoked.key_prefix,
        });
    } catch (error) {
        console.error('[apiKey.generate]', error);
        res.status(500).json({ error: 'Failed to generate key.' });
    }
};
