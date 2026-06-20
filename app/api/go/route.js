import { CORS } from '@/lib/store';

/**
 * VULN V3 (Open Redirect / A01):
 * GET /api/go?url=<destino> responde 302 con Location = url SIN validar que el
 * destino sea interno/permitido. Permite redirigir a sitios externos
 * (phishing). El Active Scan de OWASP ZAP detecta "External Redirect".
 */
export async function GET(req) {
  const url = new URL(req.url).searchParams.get('url') || '/';
  
  // Corrección (V3 Open Redirect): Se restringe la redirección a rutas relativas (locales)
  // o a una lista blanca explícita de dominios confiables (en este caso, ucn.cl).
  // Esto evita que un atacante use el endpoint para redirigir a sitios maliciosos (phishing).
  const isRelative = url.startsWith('/') && !url.startsWith('//');
  const isAllowedDomain = url.startsWith('https://www.ucn.cl');

  if (!isRelative && !isAllowedDomain) {
    return new Response('Redirección no permitida', { status: 403, headers: CORS });
  }

  return new Response(null, {
    status: 302,
    headers: { Location: url, ...CORS },
  });
}
