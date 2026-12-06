import { authenticate } from '../../../server/login'

const jsonHeaders = { 'cache-control': 'no-store' }

export async function POST(request: Request) {
  let phone: unknown
  let password: unknown
  try {
    const body = (await request.json()) as { phone?: unknown; password?: unknown }
    phone = body.phone
    password = body.password
  } catch {
    return Response.json({ error: '无法读取登录信息' }, { status: 400, headers: jsonHeaders })
  }

  const result = await authenticate(phone, password)
  if (!result.ok) {
    return Response.json({ error: result.error }, { status: result.status, headers: jsonHeaders })
  }
  return Response.json({ phone: result.phone, name: result.name }, { headers: jsonHeaders })
}
