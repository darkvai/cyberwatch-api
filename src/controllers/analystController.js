const { getAllAnalysts, provisionAnalyst } = require('../services/analystService.js');

exports.createAnalyst = async (req, res) => {
    try {
        const newAnalyst = await provisionAnalyst(req.body);
        res.status(201).json({
            message: 'Analyst provisioned successfully',
            analyst: { id: newAnalyst._id, username: newAnalyst.username },
        });
    } catch (error) {
        if (error.code === 11000) {
            return res.status(409).json({
                error: 'Username already in use',
            });
        }
        console.error('System error creating analyst:', error);
        res.status(500).json({ error: 'Internal server error. Could not provision Analyst.' });
    }
};

exports.getAllAnalyst = async (req, res) => {
    try {
        const analysts = await getAllAnalysts();
        res.status(200).json(analysts);
    } catch (error) {
        console.error('Error fetching analysts', error);
        res.status(500).json({ error: 'cant get Analyst' });
    }
};
