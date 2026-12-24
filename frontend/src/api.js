const BASE = import.meta.env.VITE_API_URL || 'https://cyberguard-backend-k52t.onrender.com'
const TOKEN_KEY = 'cyberguard_session'
export const getToken = () => sessionStorage.getItem(TOKEN_KEY)
export const saveToken = token => sessionStorage.setItem(TOKEN_KEY, token)
export const clearToken = () => sessionStorage.removeItem(TOKEN_KEY)
async function request(path, options={}) {
  const headers = new Headers(options.headers || {})
  const token = getToken()
  if (token) headers.set('Authorization', `Bearer ${token}`)
  const res = await fetch(`${BASE}/api${path}`, {...options, headers})
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try { const data=await res.json(); msg=data.detail || msg } catch {}
    throw new Error(msg)
  }
  return res
}
export async function login(email,password) {
  const res=await request('/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,password})})
  const data=await res.json(); saveToken(data.access_token); return data.user
}
export async function bootstrapAccount(values) {
  return (await request('/auth/bootstrap',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(values)})).json()
}
export async function get(path) { return (await request(path)).json() }
export async function post(path, body) { return (await request(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json() }
export async function patch(path, body) { return (await request(path,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json() }
export async function remove(path) { return (await request(path,{method:'DELETE'})).json() }
export async function upload(scanner,file,assetId) {
  const form=new FormData(); form.append('file',file)
  return (await request(`/import/${scanner}${assetId?`?asset_id=${assetId}`:''}`,{method:'POST',body:form})).json()
}
export function apiUrl(path) { return `${BASE}/api${path}` }
