/**
 * Servicio web REST para registro e inicio de sesion de usuarios.
 * Evidencia SENA: GA7-220501096-AA5-EV01 y AA5-EV02.
 * Autor: Juan Pablo Gutierrez Diaz.
 *
 * Corre directamente con Node.js sin dependencias externas:
 *   node src/servidor.js
 */
const http = require('http');
const crypto = require('crypto');

const PUERTO = process.env.PORT || 3000;

// Funcion auxiliar que cifra la contrasena con SHA-256 para no guardarla en texto plano
function cifrarContrasena(textoPlano) {
  return crypto.createHash('sha256').update(String(textoPlano)).digest('hex');
}

// Almacenamiento en memoria con un usuario inicial listo para pruebas
const usuariosRegistrados = [
  {
    idUsuario: 1,
    usuario: 'juanpablo',
    contrasenaHash: cifrarContrasena('Sena2026*'),
    fechaRegistro: new Date().toISOString(),
  },
];

// Envia una respuesta JSON estandarizada con cabeceras CORS habilitadas
function responderJson(res, codigoEstado, cuerpo) {
  res.writeHead(codigoEstado, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  });
  res.end(JSON.stringify(cuerpo, null, 2));
}

// Lee y convierte el cuerpo JSON enviado en la peticion HTTP
function leerCuerpoJson(req) {
  return new Promise((resolve, reject) => {
    let datos = '';
    req.on('data', (bloque) => {
      datos += bloque;
    });
    req.on('end', () => {
      if (!datos) return resolve({});
      try {
        resolve(JSON.parse(datos));
      } catch (err) {
        reject(new Error('El cuerpo enviado no tiene formato JSON valido'));
      }
    });
  });
}

// Creacion del servidor HTTP principal con enrutamiento de endpoints
const servidor = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    return responderJson(res, 200, { estado: 'ok' });
  }

  // Endpoint informativo GET /api/auth/usuarios para verificar registros creados
  if (req.method === 'GET' && req.url === '/api/auth/usuarios') {
    const vistaPublica = usuariosRegistrados.map((u) => ({
      idUsuario: u.idUsuario,
      usuario: u.usuario,
      fechaRegistro: u.fechaRegistro,
    }));
    return responderJson(res, 200, {
      total: vistaPublica.length,
      usuarios: vistaPublica,
    });
  }

  // Endpoint POST /api/auth/registro para dar de alta un nuevo usuario
  if (req.method === 'POST' && req.url === '/api/auth/registro') {
    try {
      const { usuario, contrasena } = await leerCuerpoJson(req);
      if (!usuario || !contrasena || String(usuario).trim().length < 3 || String(contrasena).length < 6) {
        return responderJson(res, 400, {
          autenticado: false,
          mensaje: 'Error en el registro: envía un usuario (mínimo 3 caracteres) y contraseña (mínimo 6 caracteres).',
        });
      }

      const nombreLimpio = String(usuario).trim().toLowerCase();
      const yaExiste = usuariosRegistrados.some((u) => u.usuario === nombreLimpio);
      if (yaExiste) {
        return responderJson(res, 409, {
          autenticado: false,
          mensaje: 'Error en el registro: el nombre de usuario ya se encuentra registrado.',
        });
      }

      const nuevo = {
        idUsuario: usuariosRegistrados.length + 1,
        usuario: nombreLimpio,
        contrasenaHash: cifrarContrasena(contrasena),
        fechaRegistro: new Date().toISOString(),
      };
      usuariosRegistrados.push(nuevo);

      return responderJson(res, 201, {
        estado: 'exito',
        mensaje: 'Registro de usuario completado satisfactoriamente.',
        datos: { idUsuario: nuevo.idUsuario, usuario: nuevo.usuario },
      });
    } catch (error) {
      return responderJson(res, 400, { estado: 'error', mensaje: error.message });
    }
  }

  // Endpoint POST /api/auth/login requerido por el caso de estudio
  if (req.method === 'POST' && req.url === '/api/auth/login') {
    try {
      const { usuario, contrasena } = await leerCuerpoJson(req);
      if (!usuario || !contrasena) {
        return responderJson(res, 400, {
          autenticado: false,
          mensaje: 'Error en la autenticación: debes enviar usuario y contraseña.',
        });
      }

      const nombreLimpio = String(usuario).trim().toLowerCase();
      const hashRecibido = cifrarContrasena(contrasena);
      const encontrado = usuariosRegistrados.find(
        (u) => u.usuario === nombreLimpio && u.contrasenaHash === hashRecibido
      );

      if (encontrado) {
        return responderJson(res, 200, {
          autenticado: true,
          mensaje: 'Autenticación satisfactoria',
          usuario: encontrado.usuario,
        });
      }
      return responderJson(res, 401, {
        autenticado: false,
        mensaje: 'Error en la autenticación',
      });
    } catch (error) {
      return responderJson(res, 400, { autenticado: false, mensaje: error.message });
    }
  }

  return responderJson(res, 404, { estado: 'error', mensaje: 'Ruta no encontrada en el servicio.' });
});

if (require.main === module) {
  servidor.listen(PUERTO, () => {
    console.log(`Servicio de autenticacion activo en http://localhost:${PUERTO}`);
  });
}

module.exports = servidor;
