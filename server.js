'use strict';
const express = require('express');
const app = express();
app.use(express.json({limit:'64mb'}));
app.post('/api/request', (_req,res)=>res.json({status:200,ok:true}));
app.get('/', (_req,res)=>res.type('html').send('<h1>lab</h1>'));
app.use((error, _req, res, _next) => { res.status(400).json({err: error.code || error.type || error.message}); });
app.listen(3000, '0.0.0.0', ()=>console.log('listening'));
