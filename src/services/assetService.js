const Asset = require('../models/asset');

exports.discoverAndRegisterAsset = async (hostname, ip_address) => {
    const filter = { hostname: hostname.trim().toLowerCase() };
    const update = { $set: { ip_address }, $setOnInsert: { criticality: 'Medium' } };
    const opts = { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true };
    try {
        return await Asset.findOneAndUpdate(filter, update, opts);
    } catch (err) {
        if (err.code !== 11000) throw err;
        return await Asset.findOneAndUpdate(filter, update, opts);
    }
};

exports.getAllAssets = async () => {
    return await Asset.find().sort({ createdAt: -1 });
};
