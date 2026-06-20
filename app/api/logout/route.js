import { CORS } from '@/lib/store';

export async function POST() {
  // Corrección (V5 Cookie Insegura): Se aplican los mismos atributos de seguridad al invalidar la cookie.
  return Response.json(
    { ok: true },
    { headers: { ...CORS, 'Set-Cookie': 'session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict' } }
  );
}
