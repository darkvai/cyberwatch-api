// src/middleware/validate.js
const { ZodError } = require('zod');

const validate = (schemas) => (req, res, next) => {
    try {
        req.validated = {};

        if (schemas.body) {
            const parsedBody = schemas.body.parse(req.body ?? {});
            req.body = parsedBody;
            req.validated.body = parsedBody;
        }

        if (schemas.params) {
            req.validated.params = schemas.params.parse(req.params ?? {});
        }

        if (schemas.query) {
            req.validated.query = schemas.query.parse(req.query ?? {});
        }

        return next();
    } catch (err) {
        if (err instanceof ZodError) {
            return res.status(400).json({
                error: 'Validation failed',
                details: err.issues.map((issue) => ({
                    field: issue.path.join('.') || 'body',
                    message: issue.message,
                })),
            });
        }
        return next(err);
    }
};

module.exports = { validate };
