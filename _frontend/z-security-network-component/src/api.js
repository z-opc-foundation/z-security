/**
 * 统一 JSON 请求：非 2xx 时读取响应体里的 error / message 作为错误信息抛出。
 */
export async function requestJson(url, options = {}) {
    let response
    try {
        response = await fetch(url, options)
    } catch (e) {
        if (e?.name === 'AbortError') throw e
        throw new Error(`网络请求失败：${e?.message || String(e)}`)
    }
    const text = await response.text()
    let data = null
    if (text) {
        try {
            data = JSON.parse(text)
        } catch {
            data = null
        }
    }
    if (!response.ok) {
        const bodyMessage = data && typeof data === 'object' && (data.error || data.message)
        throw new Error(bodyMessage || `HTTP ${response.status}`)
    }
    if (data === null) {
        throw new Error('响应不是合法 JSON')
    }
    return data
}
