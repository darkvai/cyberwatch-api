const express = require('express');
const incidentRouter = express.Router();
const { requireAuth, requireRole } = require('../middleware/authMiddleware.js');
const {
    getAllIncidents,
    updateIncidentStatus,
    insertIncident,
    deleteIncident,
    getIncidentById,
    escalateIncident,
} = require('../controllers/incidentController');
const { validate } = require('../middleware/inputValidation.js');
const {
    updateIncidentSchema,
    incidentIdParamSchema,
    escalateIncidentSchema,
    createIncidentSchema,
} = require('../validators/inputSchemas.js');

incidentRouter.use(requireAuth);

incidentRouter.get('/', requireRole('L1', 'L2', 'L3'), getAllIncidents);

incidentRouter.post('/', requireRole('L1', 'L2', 'L3'), validate(createIncidentSchema), insertIncident);

incidentRouter.patch('/:id', requireRole('L2', 'L3'), validate(updateIncidentSchema), updateIncidentStatus);

incidentRouter.put(
    '/:id/escalate',
    requireRole('L2', 'L3'),
    validate(escalateIncidentSchema),
    escalateIncident
);

incidentRouter.delete('/:id', requireRole('L3'), validate(incidentIdParamSchema), deleteIncident);

incidentRouter.get('/:id', requireRole('L1', 'L2', 'L3'), getIncidentById);

module.exports = incidentRouter;
