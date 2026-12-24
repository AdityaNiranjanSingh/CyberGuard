const BASE = import.meta.env.VITE_API_URL || 'https://cyberguard-backend-k52t.onrender.com'
async function request(path, options={}) {
  const res = await fetch(`${BASE}/api${path}`, options)
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try { const data=await res.json(); msg=data.detail || msg } catch {}
    throw new Error(msg)
  }
  return res
}
export async function get(path) { return (await request(path)).json() }
export async function post(path, body) { return (await request(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json() }
export async function patch(path, body) { return (await request(path,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json() }
export async function remove(path) { return (await request(path,{method:'DELETE'})).json() }
export async function upload(scanner,file,assetId) {
  const form=new FormData(); form.append('file',file)
  return (await request(`/import/${scanner}${assetId?`?asset_id=${assetId}`:''}`,{method:'POST',body:form})).json()
}
