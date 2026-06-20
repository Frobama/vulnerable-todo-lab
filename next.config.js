/**
 * next.config.js
 *
 * FIX V5 (Security Misconfiguration): Se definen security headers robustos.
 * - Content-Security-Policy (CSP): restringe las fuentes permitidas de scripts,
 *   estilos, imágenes y otros recursos para mitigar ataques XSS e inyección.
 * - X-Frame-Options: previene ataques de Clickjacking al impedir que la app
 *   sea embebida en iframes de orígenes externos (equivale a CSP frame-ancestors).
 * - X-Content-Type-Options: nosniff evita que el navegador interprete recursos
 *   con un MIME type diferente al declarado (MIME sniffing).
 * - Referrer-Policy: limita la información enviada en la cabecera Referer.
 * - Permissions-Policy: desactiva APIs de navegador no necesarias.
 */

const securityHeaders = [
  {
    // Política de Seguridad de Contenido robusta.
    // - default-src 'self': sólo recursos del mismo origen por defecto.
    // - script-src 'self' 'unsafe-inline' 'unsafe-eval': Next.js requiere ambas
    //   directivas para la hidratación de Client Components y el hot-reload en dev.
    //   En producción se puede reemplazar 'unsafe-inline' por un nonce para mayor seguridad.
    // - style-src 'self' 'unsafe-inline': permite estilos inline que Next.js
    //   necesita internamente para el renderizado de componentes.
    // - img-src 'self' data:: permite imágenes del origen y Data URIs.
    // - font-src 'self': fuentes sólo desde el mismo origen.
    // - object-src 'none': bloquea plugins (Flash, etc.).
    // - base-uri 'self': previene ataques de inyección de base tag.
    // - form-action 'self': formularios sólo pueden enviar al mismo origen.
    // - frame-ancestors 'none': equivalente a X-Frame-Options DENY (anti-clickjacking).
    // - upgrade-insecure-requests: fuerza HTTPS en recursos mixtos.
    key: 'Content-Security-Policy',
    value: [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' data:",
      "font-src 'self'",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
      "upgrade-insecure-requests",
    ].join('; '),
  },
  {
    key: 'Cross-Origin-Resource-Policy',
    value: 'same-origin',
  },
  {
    key: 'Cross-Origin-Embedder-Policy',
    value: 'require-corp',
  },
  {
    key: 'Cross-Origin-Opener-Policy',
    value: 'same-origin',
  },
  {
    // Previene Clickjacking: impide que la app sea embebida en un <iframe>
    // de cualquier otro origen. Complementa a CSP frame-ancestors 'none'.
    key: 'X-Frame-Options',
    value: 'DENY',
  },
  {
    // Evita MIME sniffing: el navegador respetará el Content-Type declarado
    // por el servidor y no intentará inferir el tipo del recurso.
    key: 'X-Content-Type-Options',
    value: 'nosniff',
  },
  {
    // Limita la información enviada en la cabecera Referer a peticiones
    // del mismo origen, y sólo el origen (sin path) en peticiones cross-origin.
    key: 'Referrer-Policy',
    value: 'strict-origin-when-cross-origin',
  },
  {
    // Desactiva APIs de navegador sensibles que esta app no requiere.
    key: 'Permissions-Policy',
    value: 'camera=(), microphone=(), geolocation=(), payment=()',
  },
];

const nextConfig = {
  poweredByHeader: false,
  async headers() {
    return [
      {
        // Aplica las cabeceras de seguridad a TODAS las rutas de la aplicación.
        source: '/:path*',
        headers: securityHeaders,
      },
    ];
  },
};

module.exports = nextConfig;
