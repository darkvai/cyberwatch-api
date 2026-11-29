const {loginAnalyst} =require('../services/authService.js')




module.exports.login_post = async (req, res) => {
    const { username, password } = req.body || {};

    if (!username || !password) {
        return res.status(400).json({ error: 'Username and password are required' });
    }

    try {
        const result = await loginAnalyst(username, password);
        if (!result || !result.analyst || !result.token) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        const { analyst, token } = result;

        res.cookie('jwt', token, {
            httpOnly: true,
            sameSite: 'lax',
            secure: process.env.NODE_ENV === 'production',
            maxAge: 3600000
        });

        return res.status(200).json({
            message: 'Authentication successful',
            analyst: analyst.username
        });
    } catch (error) {
        if (error.statusCode === 401 || /invalid|credentials|password|not found/i.test(error.message)) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }

        console.error('Login Error Details:', error);
        return res.status(500).json({ error: 'Internal server error during login' });
    }
};