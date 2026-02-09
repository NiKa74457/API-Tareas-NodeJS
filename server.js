const express = require('express');
const bodyParser = require('body-parser');
const fs = require('fs').promises;
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = 3000;
const SECRET_KEY = 'clave_secreta_actividad_3'; // Clave para firmar tokens
const ARCHIVO_TAREAS = 'tareas.json';
const ARCHIVO_USUARIOS = 'usuario.json';

app.use(bodyParser.json());

// Funciones auxiliares
async function leerDoc(archivo) {
    const data = await fs.readFile(archivo, 'utf-8');
    return JSON.parse(data);
}

async function escribirDoc(archivo, contenido) {
    await fs.writeFile(archivo, JSON.stringify(contenido, null, 2));
}

// Middleware de autenticación
const protegerRuta = (req, res, next) => {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ mensaje: 'Acceso denegado' });

    try {
        const verificado = jwt.verify(token, SECRET_KEY);
        req.user = verificado;
        next();
    } catch (error) {
        res.status(403).json({ mensaje: 'Token no válido' });
    }
};

// Rutas de Usuarios (Registro e Inicio de sesión)
app.post('/register', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        const usuarios = await leerDoc(ARCHIVO_USUARIOS);
        const passwordHash = await bcrypt.hash(password, 10);
        
        usuarios.push({ id: Date.now(), username, password: passwordHash });
        await escribirDoc(ARCHIVO_USUARIOS, usuarios);
        res.status(201).json({ mensaje: 'Usuario creado' });
    } catch (error) { next(error); }
});

app.post('/login', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        const usuarios = await leerDoc(ARCHIVO_USUARIOS);
        const usuario = usuarios.find(u => u.username === username);

        if (usuario && await bcrypt.compare(password, usuario.password)) {
            const token = jwt.sign({ id: usuario.id }, SECRET_KEY, { expiresIn: '1h' });
            res.json({ token });
        } else {
            res.status(401).json({ mensaje: 'Credenciales inválidas' });
        }
    } catch (error) { next(error); }
});

// Rutas de Tareas (Protegidas con protegerRuta)
app.get('/tareas', protegerRuta, async (req, res, next) => {
    try {
        const tareas = await leerDoc(ARCHIVO_TAREAS);
        res.json(tareas);
    } catch (error) { next(error); }
});

app.post('/tareas', protegerRuta, async (req, res, next) => {
    try {
        const { titulo, descripcion } = req.body;
        const tareas = await leerDoc(ARCHIVO_TAREAS);
        const nuevaTarea = { id: Date.now(), titulo, descripcion };
        tareas.push(nuevaTarea);
        await escribirDoc(ARCHIVO_TAREAS, tareas);
        res.status(201).json(nuevaTarea);
    } catch (error) { next(error); }
});

app.put('/tareas/:id', protegerRuta, async (req, res, next) => {
    try {
        const { id } = req.params;
        const { titulo, descripcion } = req.body;
        let tareas = await leerDoc(ARCHIVO_TAREAS);
        const indice = tareas.findIndex(t => t.id == id);
        if (indice === -1) return res.status(404).json({ mensaje: 'No encontrada' });

        tareas[indice] = { ...tareas[indice], titulo, descripcion };
        await escribirDoc(ARCHIVO_TAREAS, tareas);
        res.json(tareas[indice]);
    } catch (error) { next(error); }
});

app.delete('/tareas/:id', protegerRuta, async (req, res, next) => {
    try {
        const { id } = req.params;
        let tareas = await leerDoc(ARCHIVO_TAREAS);
        const originalLen = tareas.length;
        tareas = tareas.filter(t => t.id != id);
        if (tareas.length === originalLen) return res.status(404).json({ mensaje: 'No encontrada' });

        await escribirDoc(ARCHIVO_TAREAS, tareas);
        res.json({ mensaje: 'Eliminada' });
    } catch (error) { next(error); }
});

// Manejo de errores
app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).json({ mensaje: 'Error interno', error: err.message });
});

app.listen(PORT, () => {
    console.log(`Servidor en puerto ${PORT}`);
});