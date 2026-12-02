{\rtf1\ansi\ansicpg1252\cocoartf2907
\cocoatextscaling0\cocoaplatform0{\fonttbl\f0\froman\fcharset0 Times-Roman;}
{\colortbl;\red255\green255\blue255;\red0\green0\blue0;}
{\*\expandedcolortbl;;\cssrgb\c0\c0\c0;}
\paperw11900\paperh16840\margl1440\margr1440\vieww11520\viewh8400\viewkind0
\deftab720
\pard\pardeftab720\sa240\partightenfactor0

\f0\fs24 \cf0 \expnd0\expndtw0\kerning0
\outl0\strokewidth0 \strokec2 const COOKIE = "inv_session";\
\
const SESSION_DAYS = 7;\
\
const OTP_MINUTES = 10;\
\
 \
\
const json = (data, status = 200, extra = \{\}) =>\
\
  new Response(JSON.stringify(data), \{\
\
    status,\
\
    headers: \{\
\
      "content-type": "application/json; charset=utf-8",\
\
      "cache-control": "no-store",\
\
      ...extra\
\
    \}\
\
  \});\
\
 \
\
const html = (body, status = 200) =>\
\
  new Response(body, \{\
\
    status,\
\
    headers: \{\
\
      "content-type": "text/html; charset=utf-8",\
\
      "cache-control": "no-store"\
\
    \}\
\
  \});\
\
 \
\
const uid = () => crypto.randomUUID();\
\
 \
\
function randomCode() \{\
\
  const a = new Uint32Array(1);\
\
  crypto.getRandomValues(a);\
\
  return String(a[0] % 1000000).padStart(6, "0");\
\
\}\
\
 \
\
function randomToken() \{\
\
  const a = new Uint8Array(32);\
\
  crypto.getRandomValues(a);\
\
  return Array.from(a, x => x.toString(16).padStart(2, "0")).join("");\
\
\}\
\
 \
\
async function sha(value) \{\
\
  const data = new TextEncoder().encode(value);\
\
  const hash = await crypto.subtle.digest("SHA-256", data);\
\
  return Array.from(new Uint8Array(hash), x =>\
\
    x.toString(16).padStart(2, "0")\
\
  ).join("");\
\
\}\
\
 \
\
function cookieValue(request) \{\
\
  const raw = request.headers.get("Cookie") || "";\
\
  const part = raw.split(";").map(x => x.trim())\
\
    .find(x => x.startsWith(COOKIE + "="));\
\
  return part ? decodeURIComponent(part.slice(COOKIE.length + 1)) : "";\
\
\}\
\
 \
\
function cookieHeader(token) \{\
\
  return `$\{COOKIE\}=$\{encodeURIComponent(token)\}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=$\{SESSION_DAYS * 86400\}`;\
\
\}\
\
 \
\
function clearCookie() \{\
\
  return `$\{COOKIE\}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;\
\
\}\
\
 \
\
function safeText(value, max = 200) \{\
\
  return String(value ?? "").trim().slice(0, max);\
\
\}\
\
 \
\
function escapeHTML(value) \{\
\
  return String(value ?? "").replace(/[&<>"']/g, c => (\{\
\
    "&": "&amp;", "<": "&lt;", ">": "&gt;",\
\
    '"': "&quot;", "'": "&#39;"\
\
  \})[c]);\
\
\}\
\
 \
\
async function getUser(request, env) \{\
\
  // The HttpOnly session cookie is the persistent login credential.\
  // Do not bind authentication to sessionStorage or a specific browser tab.\
  const token = cookieValue(request);\
\
  if (!token) return null;\
\
  const tokenHash = await sha(token);\
\
  const now = Math.floor(Date.now() / 1000);\
\
  return await env.DB.prepare(`\
\
    SELECT u.id, u.name, u.email, u.role, u.status\
\
    FROM inv_sessions s\
\
    JOIN inv_users u ON u.id = s.user_id\
\
    WHERE s.token_hash = ?\
\
      AND s.expires_at > ?\
\
    LIMIT 1\
\
  `).bind(tokenHash, now).first();\
\
\}\
\
 \
\
function isAdmin(user) \{\
\
  return user && user.role === "admin" && user.status === "active";\
\
\}\
\
 \
\
async function requireUser(request, env) \{\
\
  const user = await getUser(request, env);\
\
  if (!user || user.status !== "active") \{\
\
    return \{ error: json(\{ error: "Please login first." \}, 401) \};\
\
  \}\
\
  return \{ user \};\
\
\}\
\
 \
\
async function requireAdmin(request, env) \{\
\
  const auth = await requireUser(request, env);\
\
  if (auth.error) return auth;\
\
  if (!isAdmin(auth.user)) \{\
\
    return \{ error: json(\{ error: "Admin permission required." \}, 403) \};\
\
  \}\
\
  return auth;\
\
\}\
\
 \
\
async function sendOTP(email, code, env) \{\
\
  if (!env.OTP_SCRIPT_URL || !env.OTP_SCRIPT_SECRET) \{\
\
    throw new Error("OTP sender configuration missing.");\
\
  \}\
\
 \
\
  const response = await fetch(env.OTP_SCRIPT_URL, \{\
\
    method: "POST",\
\
    headers: \{\
\
      "Content-Type": "application/json"\
\
    \},\
\
    body: JSON.stringify(\{\
\
      email: email,\
\
      otp: code,\
\
      secret: env.OTP_SCRIPT_SECRET\
\
    \})\
\
  \});\
\
 \
\
  const result = await response.json().catch(() => null);\
\
 \
\
  if (!response.ok || !result || result.success !== true) \{\
\
    throw new Error(\
\
      result?.message || "Gmail OTP sending failed."\
\
    );\
\
  \}\
\
 \
\
  return true;\
\
\}\
\
 \
\
async function requestOTP(request, env) \{\
\
  const body = await request.json().catch(() => (\{\}));\
\
  const email = safeText(body.email, 180).toLowerCase();\
\
 \
\
  if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) \{\
\
    return json(\{ error: "Please enter a valid email address." \}, 400);\
\
  \}\
\
 \
\
  const now = Math.floor(Date.now() / 1000);\
\
 \
\
  const latest = await env.DB.prepare(`\
\
    SELECT MAX(created_at) AS last_sent\
\
    FROM inv_otp_codes\
\
    WHERE email = ?\
\
  `).bind(email).first();\
\
 \
\
  if (latest?.last_sent && now - latest.last_sent < 30) \{\
\
    const remaining = 30 - (now - latest.last_sent);\
\
 \
\
    return json(\{\
\
      error: `Please wait $\{remaining\} seconds before requesting another OTP.`,\
\
      retry_after: remaining\
\
    \}, 429);\
\
  \}\
\
 \
\
  const recent = await env.DB.prepare(`\
\
    SELECT COUNT(*) AS total\
\
    FROM inv_otp_codes\
\
    WHERE email = ? AND created_at > ?\
\
  `).bind(email, now - 900).first();\
\
 \
\
  if ((recent?.total || 0) >= 3) \{\
\
    return json(\{\
\
      error: "Too many OTP requests. Please try again after 15 minutes."\
\
    \}, 429);\
\
  \}\
\
 \
\
  const code = randomCode();\
\
  const codeHash = await sha(code + env.SESSION_SECRET);\
\
  const otpId = uid();\
\
 \
\
  await env.DB.prepare(`\
\
    INSERT INTO inv_otp_codes\
\
    (id, email, otp_hash, expires_at, attempts, created_at)\
\
    VALUES (?, ?, ?, ?, 0, ?)\
\
  `).bind(\
\
    otpId,\
\
    email,\
\
    codeHash,\
\
    now + OTP_MINUTES * 60,\
\
    now\
\
  ).run();\
\
 \
\
  try \{\
\
    await sendOTP(email, code, env);\
\
  \} catch (error) \{\
\
    await env.DB.prepare(`\
\
      DELETE FROM inv_otp_codes\
\
      WHERE id = ? AND email = ?\
\
    `).bind(otpId, email).run();\
\
 \
\
    return json(\{ error: error.message \}, 502);\
\
  \}\
\
 \
\
  return json(\{\
\
    success: true,\
\
    message: "Your login OTP has been sent successfully."\
\
  \});\
\
\}\
\
 \
\
async function verifyOTP(request, env) \{\
\
  const body = await request.json().catch(() => (\{\}));\
\
 \
\
  const email = safeText(body.email, 180).toLowerCase();\
\
  const name = safeText(body.name, 100);\
\
  const code = safeText(body.code, 6);\
\
 \
\
  if (!email || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) \{\
\
    return json(\{ error: "Please enter a valid email address." \}, 400);\
\
  \}\
\
 \
\
  if (!name || name.length < 2) \{\
\
    return json(\{ error: "Please enter your full name." \}, 400);\
\
  \}\
\
 \
\
  if (!/^\\d\{6\}$/.test(code)) \{\
\
    return json(\{ error: "Please enter your 6-digit OTP." \}, 400);\
\
  \}\
\
 \
\
  const now = Math.floor(Date.now() / 1000);\
\
 \
\
  const record = await env.DB.prepare(`\
\
    SELECT id, otp_hash, expires_at, attempts\
\
    FROM inv_otp_codes\
\
    WHERE email = ?\
\
    ORDER BY created_at DESC\
\
    LIMIT 1\
\
  `).bind(email).first();\
\
 \
\
  if (!record || record.expires_at < now) \{\
\
    return json(\{\
\
      error: "Your OTP has expired. Please request a new one."\
\
    \}, 400);\
\
  \}\
\
 \
\
  if (record.attempts >= 5) \{\
\
    return json(\{\
\
      error: "Too many incorrect attempts. Please request a new OTP."\
\
    \}, 429);\
\
  \}\
\
 \
\
  const submittedHash = await sha(code + env.SESSION_SECRET);\
\
 \
\
  if (submittedHash !== record.otp_hash) \{\
\
    await env.DB.prepare(`\
\
      UPDATE inv_otp_codes\
\
      SET attempts = attempts + 1\
\
      WHERE id = ?\
\
    `).bind(record.id).run();\
\
 \
\
    return json(\{ error: "Incorrect OTP. Please try again." \}, 400);\
\
  \}\
\
 \
\
 \
\
  const existingUser = await env.DB.prepare(`\
\
    SELECT id, status, role\
\
    FROM inv_users\
\
    WHERE email = ?\
\
    LIMIT 1\
\
  `).bind(email).first();\
\
 \
\
  if (existingUser && existingUser.status === "blocked") \{\
\
    await env.DB.prepare(`\
\
      DELETE FROM inv_otp_codes WHERE email = ?\
\
    `).bind(email).run();\
\
 \
\
    return json(\{\
\
      error: "Your account has been blocked. Please contact the administrator."\
\
    \}, 403);\
\
  \}\
\
 \
\
  await env.DB.prepare(`\
\
    DELETE FROM inv_otp_codes\
\
    WHERE email = ?\
\
  `).bind(email).run();\
\
 \
\
  const isFirstAdmin =\
\
    email === String(env.ADMIN_EMAIL || "").toLowerCase();\
\
 \
\
  const userId = uid();\
\
 \
\
  await env.DB.prepare(`\
\
    INSERT OR IGNORE INTO inv_users\
\
    (id, name, email, role, status)\
\
    VALUES (?, ?, ?, ?, ?)\
\
  `).bind(\
\
    userId,\
\
    name,\
\
    email,\
\
    isFirstAdmin ? "admin" : "partner",\
\
    "active"\
\
  ).run();\
\
 \
\
  if (isFirstAdmin) \{\
\
    await env.DB.prepare(`\
\
      UPDATE inv_users\
\
      SET name = ?, role = 'admin',\
\
          status = 'active',\
\
          updated_at = CURRENT_TIMESTAMP\
\
      WHERE email = ?\
\
    `).bind(name, email).run();\
\
 \
\
  \} else \{\
\
    await env.DB.prepare(`\
\
      UPDATE inv_users\
\
      SET name = ?, role = 'partner',\
\
          status = 'active',\
\
          updated_at = CURRENT_TIMESTAMP\
\
      WHERE email = ?\
\
    `).bind(name, email).run();\
\
  \}\
\
 \
\
  const user = await env.DB.prepare(`\
\
    SELECT id, name, email, role, status\
\
    FROM inv_users\
\
    WHERE email = ?\
\
    LIMIT 1\
\
  `).bind(email).first();\
\
 \
\
  if (!user || user.status !== "active") \{\
\
    return json(\{ error: "Your account is not active." \}, 403);\
\
  \}\
\
 \
\
  const token = randomToken();\
\
  const tokenHash = await sha(token);\
\
  // Keep the legacy database column populated; it is no longer used for auth.\
  const tabKeyHash = await sha(randomToken());\
\
  const expires = now + SESSION_DAYS * 86400;\
\
 \
\
  await env.DB.prepare(`\
\
    INSERT INTO inv_sessions\
\
    (id, user_id, token_hash, tab_key_hash, expires_at, created_at)\
\
    VALUES (?, ?, ?, ?, ?, ?)\
\
  `).bind(\
\
    uid(),\
\
    user.id,\
\
    tokenHash,\
\
    tabKeyHash,\
\
    expires,\
\
    now\
\
  ).run();\
\
 \
\
  return json(\
\
    \{ success: true, user \},\
\
    200,\
\
    \{ "Set-Cookie": cookieHeader(token) \}\
\
  );\
\
\}\
\
 \
\
async function logout(request, env) \{\
\
  const token = cookieValue(request);\
\
  if (token) \{\
\
    await env.DB.prepare(\
\
      "DELETE FROM inv_sessions WHERE token_hash = ?"\
\
    ).bind(await sha(token)).run();\
\
  \}\
\
  return json(\{ success: true \}, 200, \{\
\
    "Set-Cookie": clearCookie()\
\
  \});\
\
\}\
\
 \
\
async function dashboard(request, env) \{\
\
  const auth = await requireUser(request, env);\
\
  if (auth.error) return auth;\
\
 \
\
  const items = await env.DB.prepare(`\
\
    SELECT id, name, category, unit, opening_stock,\
\
           current_stock, minimum_stock, is_active\
\
    FROM inv_items\
\
    WHERE is_active = 1\
\
    ORDER BY name COLLATE NOCASE\
\
  `).all();\
\
 \
\
  const transactions = await env.DB.prepare(`\
\
    SELECT t.id, t.item_id, i.name AS item_name, i.unit,\
\
           t.transaction_type, t.quantity, t.balance_after,\
\
           t.transaction_date, t.created_at, t.notes\
\
    FROM inv_transactions t\
\
    JOIN inv_items i ON i.id = t.item_id\
\
    ORDER BY t.transaction_date DESC, t.created_at DESC\
\
  `).all();\
\
 \
\
  const summary = await env.DB.prepare(`\
\
    SELECT\
\
      COUNT(*) AS total_items,\
\
      SUM(CASE WHEN current_stock <= minimum_stock THEN 1 ELSE 0 END) AS low_stock\
\
    FROM inv_items WHERE is_active = 1\
\
  `).first();\
\
 \
\
  return json(\{\
\
    user: auth.user,\
\
    summary,\
\
    items: items.results || [],\
\
    transactions: transactions.results || []\
\
  \});\
\
\}\
\
 \
\
async function createItem(request, env, user) \{\
\
  const b = await request.json().catch(() => (\{\}));\
\
  const name = safeText(b.name, 120);\
\
  const category = safeText(b.category, 80);\
\
  const unit = safeText(b.unit || "Piece", 30);\
\
  const opening = Number(b.opening_stock || 0);\
\
  const minimum = Number(b.minimum_stock || 0);\
\
 \
\
  if (!name || !Number.isFinite(opening) || !Number.isFinite(minimum) ||\
\
      opening < 0 || minimum < 0) \{\
\
    return json(\{ error: "Item details check karo." \}, 400);\
\
  \}\
\
 \
\
  const id = uid();\
\
  const date = safeText(b.date, 10) || new Date().toISOString().slice(0, 10);\
\
 \
\
  await env.DB.prepare(`\
\
    INSERT INTO inv_items\
\
    (id, name, category, unit, opening_stock, current_stock, minimum_stock)\
\
    VALUES (?, ?, ?, ?, ?, ?, ?)\
\
  `).bind(id, name, category, unit, opening, opening, minimum).run();\
\
 \
\
  if (opening > 0) \{\
\
    await env.DB.prepare(`\
\
      INSERT INTO inv_transactions\
\
      (id, item_id, transaction_type, quantity, balance_after,\
\
       transaction_date, notes, created_by)\
\
      VALUES (?, ?, 'received', ?, ?, ?, 'Opening stock', ?)\
\
    `).bind(uid(), id, opening, opening, date, user.id).run();\
\
  \}\
\
 \
\
  await evaluateInventoryItem(env, id);\
\
  return json(\{ success: true, id \});\
\
\}\
\
 \
\
async function editItem(request, env, id) \{\
\
  const b = await request.json().catch(() => (\{\}));\
\
  const name = safeText(b.name, 120);\
\
  const category = safeText(b.category, 80);\
\
  const unit = safeText(b.unit, 30);\
\
  const minimum = Number(b.minimum_stock);\
\
 \
\
  if (!name || !unit || !Number.isFinite(minimum) || minimum < 0) \{\
\
    return json(\{ error: "Item details check karo." \}, 400);\
\
  \}\
\
 \
\
  const result = await env.DB.prepare(`\
\
    UPDATE inv_items\
\
    SET name = ?, category = ?, unit = ?, minimum_stock = ?,\
\
        updated_at = CURRENT_TIMESTAMP\
\
    WHERE id = ?\
\
  `).bind(name, category, unit, minimum, id).run();\
\
 \
\
  if (!result.meta?.changes) \{\
\
    return json(\{ error: "Item nahi mila." \}, 404);\
\
  \}\
\
 \
\
  await evaluateInventoryItem(env, id);\
\
  return json(\{ success: true \});\
\
\}\
\
 \
\
async function stockTransaction(request, env, user) \{\
\
  const b = await request.json().catch(() => (\{\}));\
\
  const itemId = safeText(b.item_id, 80);\
\
  const type = safeText(b.transaction_type, 20);\
\
  const qty = Number(b.quantity);\
\
  const date = safeText(b.transaction_date, 10);\
\
  const notes = safeText(b.notes, 500);\
\
 \
\
  if (\
\
    !itemId ||\
\
    !["received", "issued", "adjustment"].includes(type) ||\
\
    !Number.isFinite(qty) ||\
\
    qty === 0 ||\
\
    !/^\\d\{4\}-\\d\{2\}-\\d\{2\}$/.test(date)\
\
  ) \{\
\
    return json(\{ error: "Transaction details sahi bharo." \}, 400);\
\
  \}\
\
 \
\
  if (type !== "adjustment" && qty < 0) \{\
\
    return json(\{\
\
      error: "Received/issued quantity positive honi chahiye."\
\
    \}, 400);\
\
  \}\
\
 \
\
  const delta =\
\
    type === "received" ? qty :\
\
    type === "issued" ? -qty : qty;\
\
 \
\
  const id = uid();\
\
 \
\
  const results = await env.DB.batch([\
\
    env.DB.prepare(`\
\
      UPDATE inv_items\
\
      SET current_stock = current_stock + ?,\
\
          updated_at = CURRENT_TIMESTAMP\
\
      WHERE id = ?\
\
        AND current_stock + ? >= 0\
\
        AND is_active = 1\
\
    `).bind(delta, itemId, delta),\
\
 \
\
    env.DB.prepare(`\
\
      INSERT INTO inv_transactions\
\
      (id, item_id, transaction_type, quantity, balance_after,\
\
       transaction_date, notes, created_by)\
\
      SELECT ?, id, ?, ?, current_stock, ?, ?, ?\
\
      FROM inv_items\
\
      WHERE id = ? AND changes() > 0\
\
    `).bind(\
\
      id,\
\
      type,\
\
      delta,\
\
      date,\
\
      notes,\
\
      user.id,\
\
      itemId\
\
    )\
\
  ]);\
\
 \
\
  if (!results[0]?.meta?.changes) \{\
\
    return json(\{\
\
      error: "Item nahi mila ya stock kam hai. Transaction save nahi hua."\
\
    \}, 400);\
\
  \}\
\
 \
\
  await evaluateInventoryItem(env, itemId);\
\
  return json(\{ success: true \});\
\
\}\
\
 \
\
async function adminUsers(request, env) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth;\
\
 \
\
  const users = await env.DB.prepare(`\
\
    SELECT id, name, email, role, status, created_at\
\
    FROM inv_users\
\
    ORDER BY created_at DESC\
\
  `).all();\
\
 \
\
  return json(\{ users: users.results || [] \});\
\
\}\
\
 \
\
async function updateUser(request, env, id) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth;\
\
 \
\
  const b = await request.json().catch(() => (\{\}));\
\
  const status = safeText(b.status, 20);\
\
 \
\
  if (!["active", "blocked"].includes(status)) \{\
\
    return json(\{ error: "Invalid account status." \}, 400);\
\
  \}\
\
 \
\
  const target = await env.DB.prepare(\
\
    "SELECT email, role FROM inv_users WHERE id = ?"\
\
  ).bind(id).first();\
\
 \
\
  if (!target) return json(\{ error: "User nahi mila." \}, 404);\
\
  if (target.role === "admin") \{\
\
    return json(\{ error: "Admin account ko yahan change nahi kar sakte." \}, 403);\
\
  \}\
\
 \
\
  await env.DB.prepare(`\
\
    UPDATE inv_users SET status = ?, updated_at = CURRENT_TIMESTAMP\
\
    WHERE id = ?\
\
  `).bind(status, id).run();\
\
 \
\
  if (status === "blocked") \{\
\
    await env.DB.prepare(\
\
      "DELETE FROM inv_sessions WHERE user_id = ?"\
\
    ).bind(id).run();\
\
  \}\
\
 \
\
  return json(\{ success: true \});\
\
\}\
\
async function getVendors(request, env) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
 \
\
  const result = await env.DB.prepare(`\
\
    SELECT id, name, phone\
\
    FROM inv_vendors\
\
    ORDER BY name COLLATE NOCASE\
\
  `).all();\
\
 \
\
  return json(\{ vendors: result.results || [] \});\
\
\}\
\
 \
\
async function addVendor(request, env) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
 \
\
  const body = await request.json().catch(() => (\{\}));\
\
  const name = safeText(body.name, 120);\
\
  const phone = safeText(body.phone, 20).replace(/\\D/g, "");\
\
 \
\
  if (!name || !/^\\d\{10\}$/.test(phone)) \{\
\
    return json(\{ error: "Enter vendor name and valid 10-digit phone number." \}, 400);\
\
  \}\
\
 \
\
  try \{\
\
    await env.DB.prepare(`\
\
      INSERT INTO inv_vendors (id, name, phone)\
\
      VALUES (?, ?, ?)\
\
    `).bind(uid(), name, phone).run();\
\
 \
\
    return json(\{ success: true \});\
\
  \} catch (error) \{\
\
    return json(\{ error: "This phone number is already registered." \}, 409);\
\
  \}\
\
\}\
\
 \
\
async function editVendor(request, env, id) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
 \
\
  const body = await request.json().catch(() => (\{\}));\
\
  const name = safeText(body.name, 120);\
\
  const phone = safeText(body.phone, 20).replace(/\\D/g, "");\
\
 \
\
  if (!name || !/^\\d\{10\}$/.test(phone)) \{\
\
    return json(\{ error: "Enter vendor name and valid 10-digit phone number." \}, 400);\
\
  \}\
\
 \
\
  try \{\
\
    const result = await env.DB.prepare(`\
\
      UPDATE inv_vendors\
\
      SET name = ?, phone = ?, updated_at = CURRENT_TIMESTAMP\
\
      WHERE id = ?\
\
    `).bind(name, phone, id).run();\
\
 \
\
    if (!result.meta?.changes) \{\
\
      return json(\{ error: "Vendor not found." \}, 404);\
\
    \}\
\
 \
\
    return json(\{ success: true \});\
\
  \} catch (error) \{\
\
    return json(\{ error: "This phone number is already registered." \}, 409);\
\
  \}\
\
\}\
\
 \
\
async function deleteVendor(request, env, id) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
 \
\
  const vendor = await env.DB.prepare(\
\
    "SELECT id FROM inv_vendors WHERE id = ?"\
\
  ).bind(id).first();\
\
 \
\
  if (!vendor) \{\
\
    return json(\{ error: "Vendor not found." \}, 404);\
\
  \}\
\
 \
\
  const history = await env.DB.prepare(\
\
    "SELECT COUNT(*) AS total FROM inv_vendor_rates WHERE vendor_id = ?"\
\
  ).bind(id).first();\
\
 \
\
  if ((history?.total || 0) > 0) \{\
\
    return json(\{\
\
      error: "This vendor has saved rate history and cannot be deleted. Keep the vendor to preserve historical comparison records."\
\
    \}, 409);\
\
  \}\
\
 \
\
  await env.DB.prepare(\
\
    "DELETE FROM inv_vendors WHERE id = ?"\
\
  ).bind(id).run();\
\
 \
\
  return json(\{ success: true \});\
\
\}\
\
 \
\
async function getRateComparison(request, env) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
 \
\
  const products = await env.DB.prepare(`\
\
    SELECT id, name, unit, existing_rate, created_at, updated_at\
\
    FROM inv_rate_products\
\
    ORDER BY name COLLATE NOCASE\
\
  `).all();\
\
 \
\
  const vendors = await env.DB.prepare(`\
\
    SELECT id, name, phone FROM inv_vendors\
\
    ORDER BY name COLLATE NOCASE\
\
  `).all();\
\
 \
\
  const rates = await env.DB.prepare(`\
\
    SELECT r.id, r.product_id, r.vendor_id, r.rate, r.rate_date,\
\
           r.notes, r.created_at, p.name AS product_name,\
\
           p.unit AS product_unit, p.existing_rate,\
\
           v.name AS vendor_name\
\
    FROM inv_vendor_rates r\
\
    JOIN inv_rate_products p ON p.id = r.product_id\
\
    JOIN inv_vendors v ON v.id = r.vendor_id\
\
    ORDER BY r.rate_date DESC, r.created_at DESC, r.rowid DESC\
\
  `).all();\
\
 \
\
  return json(\{\
\
    products: products.results || [],\
\
    vendors: vendors.results || [],\
\
    rates: rates.results || []\
\
  \});\
\
\}\
\
 \
\
async function createRateProduct(request, env) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
 \
\
  const body = await request.json().catch(() => (\{\}));\
\
  const name = safeText(body.name, 120);\
\
  const unit = safeText(body.unit || "Kg", 30);\
\
  const rawRate = body.existing_rate;\
\
  const existingRate =\
\
    rawRate === "" || rawRate === null || rawRate === undefined\
\
      ? null : Number(rawRate);\
\
 \
\
  if (!name || (existingRate !== null &&\
\
      (!Number.isFinite(existingRate) || existingRate < 0))) \{\
\
    return json(\{\
\
      error: "Enter a product name and a valid existing rate."\
\
    \}, 400);\
\
  \}\
\
 \
\
  try \{\
\
    await env.DB.prepare(`\
\
      INSERT INTO inv_rate_products (id, name, unit, existing_rate)\
\
      VALUES (?, ?, ?, ?)\
\
    `).bind(uid(), name, unit, existingRate).run();\
\
  \} catch (error) \{\
\
    return json(\{\
\
      error: "This product already exists or could not be saved."\
\
    \}, 409);\
\
  \}\
\
 \
\
  return json(\{ success: true \});\
\
\}\
\
 \
\
async function updateRateProduct(request, env, id) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
 \
\
  const body = await request.json().catch(() => (\{\}));\
\
  const name = safeText(body.name, 120);\
\
  const unit = safeText(body.unit || "Kg", 30);\
\
  const rawRate = body.existing_rate;\
\
  const existingRate =\
\
    rawRate === "" || rawRate === null || rawRate === undefined\
\
      ? null : Number(rawRate);\
\
 \
\
  if (!name || (existingRate !== null &&\
\
      (!Number.isFinite(existingRate) || existingRate < 0))) \{\
\
    return json(\{\
\
      error: "Enter a product name and a valid existing rate."\
\
    \}, 400);\
\
  \}\
\
 \
\
  try \{\
\
    const result = await env.DB.prepare(`\
\
      UPDATE inv_rate_products\
\
      SET name = ?, unit = ?, existing_rate = ?,\
\
          updated_at = CURRENT_TIMESTAMP\
\
      WHERE id = ?\
\
    `).bind(name, unit, existingRate, id).run();\
\
 \
\
    if (!result.meta?.changes) \{\
\
      return json(\{ error: "Product not found." \}, 404);\
\
    \}\
\
  \} catch (error) \{\
\
    return json(\{\
\
      error: "Product name already exists or could not be updated."\
\
    \}, 409);\
\
  \}\
\
 \
\
  return json(\{ success: true \});\
\
\}\
\
 \
\
async function createVendorRate(request, env, user) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
 \
\
  const body = await request.json().catch(() => (\{\}));\
\
  const productId = safeText(body.product_id, 80);\
\
  const vendorId = safeText(body.vendor_id, 80);\
\
  const rate = Number(body.rate);\
\
  const rateDate = safeText(body.rate_date, 10) ||\
\
    new Date().toISOString().slice(0, 10);\
\
  const notes = safeText(body.notes, 500);\
\
 \
\
  if (!productId || !vendorId || !Number.isFinite(rate) || rate < 0 ||\
\
      !/^\\d\{4\}-\\d\{2\}-\\d\{2\}$/.test(rateDate)) \{\
\
    return json(\{\
\
      error: "Select a product and vendor, and enter a valid rate and date."\
\
    \}, 400);\
\
  \}\
\
 \
\
  const product = await env.DB.prepare(\
\
    "SELECT id FROM inv_rate_products WHERE id = ?"\
\
  ).bind(productId).first();\
\
 \
\
  const vendor = await env.DB.prepare(\
\
    "SELECT id FROM inv_vendors WHERE id = ?"\
\
  ).bind(vendorId).first();\
\
 \
\
  if (!product || !vendor) \{\
\
    return json(\{\
\
      error: "Selected product or vendor was not found."\
\
    \}, 404);\
\
  \}\
\
 \
\
  await env.DB.prepare(`\
\
    INSERT INTO inv_vendor_rates\
\
    (id, product_id, vendor_id, rate, rate_date, notes, created_by)\
\
    VALUES (?, ?, ?, ?, ?, ?, ?)\
\
  `).bind(\
\
    uid(), productId, vendorId, rate, rateDate, notes, user.id\
\
  ).run();\
\
 \
\
  return json(\{ success: true \});\
\
\}\
\
async function listPurchaseOrders(request, env) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
  const result = await env.DB.prepare(`\
\
    SELECT po.id, po.po_number, po.vendor_id, po.vendor_name,\
\
           po.vendor_phone, po.order_date, po.total_amount,\
\
           po.tax_amount, po.status, po.created_at,\
\
           (SELECT COUNT(*) FROM inv_purchase_order_items i WHERE i.po_id = po.id) AS item_count,\
\
           (SELECT COALESCE(SUM(ri.received_qty * ri.rate), 0)\
\
              FROM inv_purchase_receipt_items ri\
\
              JOIN inv_purchase_receipts rr ON rr.id = ri.receipt_id\
\
             WHERE rr.po_id = po.id) AS received_value\
\
      FROM inv_purchase_orders po\
\
     ORDER BY po.created_at DESC\
\
     LIMIT 300\
\
  `).all();\
\
  return json(\{ orders: result.results || [] \});\
\
\}\
\
 \
\
async function getPurchaseOrder(request, env, id) \{\
\
  const auth = await requireAdmin(request, env);\
\
  if (auth.error) return auth.error;\
\
  const order = await env.DB.prepare(\
\
    `SELECT * FROM inv_purchase_orders WHERE id = ? LIMIT 1`\
\
  ).bind(id).first();\
\
  if (!order) return json(\{ error: "Purchase Order not found." \}, 404);\
\
 \
\
  const items = await env.DB.prepare(`\
\
    SELECT i.id, i.rate_product_id, i.item_name, i.unit, i.quantity,\
           i.rate, i.amount, i.inventory_item_id, i.remark,\
           CASE WHEN i.remark LIKE 'Rate pending%' THEN 1 ELSE 0 END AS rate_pending,\
           COALESCE((SELECT SUM(ri.received_qty)\
\
                       FROM inv_purchase_receipt_items ri\
\
                       JOIN inv_purchase_receipts rr ON rr.id = ri.receipt_id\
\
                      WHERE rr.po_id = i.po_id AND ri.po_item_id = i.id), 0) AS received_qty\
\
      FROM inv_purchase_order_items i\
\
     WHERE i.po_id = ?\
\
     ORDER BY i.rowid\
\
  `).bind(id).all();\
\
 \
\
  const receipts = await env.DB.prepare(`\
\
    SELECT r.id, r.received_date, r.tax_amount, r.created_at,\
\
           COALESCE(SUM(ri.amount), 0) AS items_amount,\
\
           COALESCE(SUM(ri.amount), 0) + r.tax_amount AS grand_total\
\
      FROM inv_purchase_receipts r\
\
      LEFT JOIN inv_purchase_receipt_items ri ON ri.receipt_id = r.id\
\
     WHERE r.po_id = ?\
\
     GROUP BY r.id\
\
     ORDER BY r.received_date DESC, r.created_at DESC\
\
  `).bind(id).all();\
\
 \
\
  const receiptItems = await env.DB.prepare(`\
\
    SELECT ri.id, ri.receipt_id, ri.po_item_id, ri.received_qty,\
\
           ri.rate, ri.amount, r.received_date, i.item_name, i.unit\
\
      FROM inv_purchase_receipt_items ri\
\
      JOIN inv_purchase_receipts r ON r.id = ri.receipt_id\
\
      JOIN inv_purchase_order_items i ON i.id = ri.po_item_id\
\
     WHERE r.po_id = ?\
\
     ORDER BY r.received_date DESC, ri.created_at DESC\
\
  `).bind(id).all();\
\
 \
\
  return json(\{\
\
    order,\
\
    items: items.results || [],\
\
    receipts: receipts.results || [],\
\
    receipt_items: receiptItems.results || []\
\
  \});\
\
\}\
\
 \
\
async function createPurchaseOrder(request, env, user) \{\
\
  const b = await request.json().catch(() => (\{\}));\
\
  const vendorId = safeText(b.vendor_id, 80);\
\
  const orderDate = safeText(b.order_date, 10);\
\
  const taxAmount = Number(b.tax_amount || 0);\
\
  const items = Array.isArray(b.items) ? b.items : [];\
\
 \
\
  if (!vendorId || !/^\\d\{4\}-\\d\{2\}-\\d\{2\}$/.test(orderDate) ||\
\
      !Number.isFinite(taxAmount) || taxAmount < 0 || !items.length || items.length > 100) \{\
\
    return json(\{ error: "Please enter valid vendor, ordered date, items and tax." \}, 400);\
\
  \}\
\
  const vendor = await env.DB.prepare(\
\
    "SELECT id, name, phone FROM inv_vendors WHERE id = ? LIMIT 1"\
\
  ).bind(vendorId).first();\
\
  if (!vendor) return json(\{ error: "Selected vendor was not found." \}, 404);\
\
 \
\
  const cleanItems = [];\
\
  for (const item of items) \{\
\
    const name = safeText(item.name, 120);\
\
    const unit = safeText(item.unit || "Piece", 30);\
\
    const quantity = Number(item.quantity);\
\
    const rateMissing = item.rate === null || item.rate === undefined || item.rate === "";\
\
    const rate = rateMissing ? null : Number(item.rate);\
\
    if (!name || !unit || !Number.isFinite(quantity) || quantity <= 0 ||\
\
        (!rateMissing && (!Number.isFinite(rate) || rate < 0))) \{\
\
      return json(\{ error: "Each item needs a name, unit and positive quantity. Rate is optional; if supplied, it must be zero or greater." \}, 400);\
\
    \}\
\
    const rateProduct = await env.DB.prepare(\
\
      "SELECT id FROM inv_rate_products WHERE name = ? COLLATE NOCASE LIMIT 1"\
\
    ).bind(name).first();\
\
    const inventoryItem = await env.DB.prepare(\
\
      "SELECT id FROM inv_items WHERE name = ? COLLATE NOCASE AND is_active = 1 LIMIT 1"\
\
    ).bind(name).first();\
\
    cleanItems.push(\{\
\
      id: uid(), name, unit, quantity, rate,\
\
      amount: rate === null ? 0 : Number((quantity * rate).toFixed(2)),\
\
      rate_product_id: rateProduct?.id || null,\
\
      inventory_item_id: inventoryItem?.id || null\
\
    \});\
\
  \}\
\
  const subtotal = cleanItems.reduce((sum, item) => sum + item.amount, 0);\
\
  const grandTotal = Number((subtotal + taxAmount).toFixed(2));\
\
  const id = uid();\
\
  const poNumber = "PO-" + orderDate.replace(/-/g, "") + "-" + id.replace(/-/g, "").slice(0, 6).toUpperCase();\
\
  const statements = [\
\
    env.DB.prepare(`\
\
      INSERT INTO inv_purchase_orders\
\
      (id, po_number, vendor_id, vendor_name, vendor_phone, order_date,\
\
       total_amount, tax_amount, status, notes, created_by)\
\
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?)\
\
    `).bind(id, poNumber, vendor.id, vendor.name, vendor.phone, orderDate, grandTotal, taxAmount, user.id)\
\
  ];\
\
  for (const item of cleanItems) \{\
\
    statements.push(env.DB.prepare(`\
\
      INSERT INTO inv_purchase_order_items\
      (id, po_id, rate_product_id, inventory_item_id, item_name, unit, quantity, rate, amount, remark)\
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)\
    `).bind(item.id, id, item.rate_product_id, item.inventory_item_id,\
      item.name, item.unit, item.quantity,\
      item.rate === null || item.rate === undefined ? 0 : item.rate,\
      item.amount,\
      item.rate === null || item.rate === undefined ? "Rate pending - enter actual rate during receiving" : null));\
\
  \}\
\
  await env.DB.batch(statements);\
\
  return json(\{ success: true, id, po_number: poNumber, vendor, items: cleanItems, tax_amount: taxAmount, total_amount: grandTotal \});\
\
\}\
\
 \
\
async function createPurchaseReceipt(request, env, user, poId) \{\
\
  const b = await request.json().catch(() => (\{\}));\
\
  const receivedDate = safeText(b.received_date, 10);\
\
  const taxAmount = Number(b.tax_amount || 0);\
\
  const inputItems = Array.isArray(b.items) ? b.items : [];\
\
  if (!/^\\d\{4\}-\\d\{2\}-\\d\{2\}$/.test(receivedDate) || !Number.isFinite(taxAmount) || taxAmount < 0 || !inputItems.length) \{\
\
    return json(\{ error: "Enter a valid received date, tax and at least one received item." \}, 400);\
\
  \}\
\
  const order = await env.DB.prepare(\
\
    "SELECT id, po_number, status FROM inv_purchase_orders WHERE id = ? LIMIT 1"\
\
  ).bind(poId).first();\
\
  if (!order) return json(\{ error: "Purchase Order not found." \}, 404);\
\
  if (order.status === "fully_received") return json(\{ error: "This Purchase Order is already fully received." \}, 409);\
\
 \
\
  const ordered = await env.DB.prepare(`\
\
    SELECT i.id, i.item_name, i.unit, i.quantity, i.rate, i.inventory_item_id,\
\
           COALESCE((SELECT SUM(ri.received_qty)\
\
                       FROM inv_purchase_receipt_items ri\
\
                       JOIN inv_purchase_receipts rr ON rr.id = ri.receipt_id\
\
                      WHERE rr.po_id = i.po_id AND ri.po_item_id = i.id), 0) AS received_qty\
\
      FROM inv_purchase_order_items i WHERE i.po_id = ?\
\
  `).bind(poId).all();\
\
  const orderMap = new Map((ordered.results || []).map(x => [x.id, x]));\
\
  const receiptItems = [];\
\
  const seenPOItems = new Set();\
\
  for (const input of inputItems) \{\
\
    const poItemId = safeText(input.po_item_id, 80);\
\
    const item = orderMap.get(poItemId);\
\
    if (seenPOItems.has(poItemId)) \{\
\
      return json(\{ error: "A Purchase Order item was submitted more than once." \}, 400);\
\
    \}\
\
    seenPOItems.add(poItemId);\
\
    const qty = Number(input.received_qty);\
\
    const rateMissing = input.rate === null || input.rate === undefined || String(input.rate).trim() === "";\
    const rate = rateMissing ? NaN : Number(input.rate);\
\
    if (!item || !Number.isFinite(qty) || qty < 0 || (qty > 0 && rateMissing) || !Number.isFinite(rate) || rate < 0) \{\
\
      return json(\{ error: "Enter the actual received rate for every item with a received quantity." \}, 400);\
\
    \}\
\
    if (qty === 0) continue;\
\
    const remaining = Number(item.quantity) - Number(item.received_qty);\
\
    if (qty > remaining + 0.000001) \{\
\
      return json(\{ error: item.item_name + ": received quantity cannot exceed remaining ordered quantity (" + remaining + " " + item.unit + ")." \}, 400);\
\
    \}\
\
    receiptItems.push(\{\
\
      id: uid(), po_item_id: poItemId, qty, rate,\
\
      amount: Number((qty * rate).toFixed(2)),\
\
      inventory_item_id: item.inventory_item_id,\
\
      item_name: item.item_name\
\
    \});\
\
  \}\
\
  if (!receiptItems.length) return json(\{ error: "Enter a received quantity for at least one item." \}, 400);\
\
 \
\
  const receiptId = uid();\
\
  const statements = [env.DB.prepare(`\
\
    INSERT INTO inv_purchase_receipts (id, po_id, received_date, tax_amount, notes, created_by)\
\
    VALUES (?, ?, ?, ?, NULL, ?)\
\
  `).bind(receiptId, poId, receivedDate, taxAmount, user.id)];\
\
 \
\
  for (const item of receiptItems) \{\
\
    statements.push(env.DB.prepare(`\
\
      INSERT INTO inv_purchase_receipt_items\
\
      (id, receipt_id, po_item_id, received_qty, rate, amount)\
\
      VALUES (?, ?, ?, ?, ?, ?)\
\
    `).bind(item.id, receiptId, item.po_item_id, item.qty, item.rate, item.amount));\
\
 \
\
    if (item.inventory_item_id) \{\
\
      const transactionId = uid();\
\
      statements.push(env.DB.prepare(`\
\
        UPDATE inv_items\
\
           SET current_stock = current_stock + ?, updated_at = CURRENT_TIMESTAMP\
\
         WHERE id = ? AND is_active = 1\
\
      `).bind(item.qty, item.inventory_item_id));\
\
      statements.push(env.DB.prepare(`\
\
        INSERT INTO inv_transactions\
\
        (id, item_id, transaction_type, quantity, balance_after,\
\
         transaction_date, notes, created_by)\
\
        SELECT ?, id, 'received', ?, current_stock, ?, ?, ?\
\
          FROM inv_items WHERE id = ? AND changes() > 0\
\
      `).bind(transactionId, item.qty, receivedDate,\
\
        "Purchase receipt for " + order.po_number, user.id, item.inventory_item_id));\
\
    \}\
\
  \}\
\
  await env.DB.batch(statements);\
  for (const item of receiptItems) \{\
    if (item.inventory_item_id) await evaluateInventoryItem(env, item.inventory_item_id);\
  \}\
\
 \
\
  const totals = await env.DB.prepare(`\
\
    SELECT SUM(i.quantity) AS ordered_qty,\
\
           COALESCE((SELECT SUM(ri.received_qty)\
\
             FROM inv_purchase_receipt_items ri\
\
             JOIN inv_purchase_receipts rr ON rr.id = ri.receipt_id\
\
             JOIN inv_purchase_order_items ii ON ii.id = ri.po_item_id\
\
            WHERE rr.po_id = ?), 0) AS received_qty\
\
      FROM inv_purchase_order_items i WHERE i.po_id = ?\
\
  `).bind(poId, poId).first();\
\
  const status = Number(totals?.received_qty || 0) + 0.000001 >= Number(totals?.ordered_qty || 0)\
\
    ? "fully_received" : "partially_received";\
\
  await env.DB.prepare(\
\
    "UPDATE inv_purchase_orders SET status = ? WHERE id = ?"\
\
  ).bind(status, poId).run();\
\
 \
\
  return json(\{ success: true, receipt_id: receiptId, status,\
\
    inventory_updated: receiptItems.filter(x => x.inventory_item_id).length \});\
\
\}\
\
 \
\
\
// AI PURCHASING ASSISTANT - PHASE 1: deterministic inventory monitoring\
async function evaluateInventoryItem(env, itemId) \{\
  const item = await env.DB.prepare(`\
    SELECT id, name, unit, current_stock, minimum_stock, is_active\
      FROM inv_items WHERE id = ? LIMIT 1\
  `).bind(itemId).first();\
  if (!item || Number(item.is_active) !== 1) return;\
\
  const rule = await env.DB.prepare(`\
    SELECT target_stock, early_alert_buffer, is_enabled\
      FROM inv_purchase_rules WHERE item_id = ? LIMIT 1\
  `).bind(itemId).first();\
  const buffer = rule && Number(rule.is_enabled) === 1\
    ? Math.max(0, Number(rule.early_alert_buffer || 0)) : 0;\
  const minimum = Math.max(0, Number(item.minimum_stock || 0));\
  const threshold = minimum + buffer;\
  const stock = Number(item.current_stock || 0);\
  const alertType = stock <= minimum ? "minimum_stock" :\
    (buffer > 0 && stock <= threshold ? "early_warning" : null);\
  const open = await env.DB.prepare(`\
    SELECT id, status, alert_type FROM inv_ai_alerts WHERE item_id = ? AND status IN ('open', 'acknowledged') LIMIT 1\
  `).bind(itemId).first();\
\
  if (!alertType) \{\
    if (open) await env.DB.prepare(`\
      UPDATE inv_ai_alerts SET status = 'resolved', updated_at = CURRENT_TIMESTAMP\
       WHERE id = ?\
    `).bind(open.id).run();\
    return;\
  \}\
\
  const message = alertType === "minimum_stock"\
    ? `$\{item.name\} has reached or fallen below its minimum stock.`\
    : `$\{item.name\} is within its configured early-warning buffer.`;\
  if (open) \{\
    await env.DB.prepare(`\
      UPDATE inv_ai_alerts\
         SET status = CASE WHEN alert_type <> ? THEN 'open' ELSE status END,\
             alert_type = ?, current_stock = ?, threshold_stock = ?, message = ?,\
             updated_at = CURRENT_TIMESTAMP\
       WHERE id = ?\
    `).bind(alertType, alertType, stock, threshold, message, open.id).run();\
  \} else \{\
    await env.DB.prepare(`\
      INSERT INTO inv_ai_alerts\
        (id, item_id, alert_type, current_stock, threshold_stock, message, status)\
      VALUES (?, ?, ?, ?, ?, ?, 'open')\
    `).bind(uid(), itemId, alertType, stock, threshold, message).run();\
  \}\
\}\
\
async function runInventorySafetyCheck(env) \{\
  const rows = await env.DB.prepare(`\
    SELECT id FROM inv_items WHERE is_active = 1\
  `).all();\
  for (const row of (rows.results || [])) \{\
    await evaluateInventoryItem(env, row.id);\
  \}\
  await env.DB.prepare(`\
    INSERT INTO inv_monitor_runs (id, run_type, items_checked, completed_at)\
    VALUES (?, 'daily_safety_check', ?, CURRENT_TIMESTAMP)\
  `).bind(uid(), (rows.results || []).length).run();\
  return \{ checked: (rows.results || []).length \};\
\}\
\
async function getInventoryRules(request, env) \{\
  const auth = await requireAdmin(request, env);\
  if (auth.error) return auth;\
  const result = await env.DB.prepare(`\
    SELECT i.id AS item_id, i.name, i.unit, i.current_stock, i.minimum_stock,\
           r.target_stock, COALESCE(r.early_alert_buffer, 0) AS early_alert_buffer,\
           COALESCE(r.is_enabled, 1) AS is_enabled\
      FROM inv_items i\
      LEFT JOIN inv_purchase_rules r ON r.item_id = i.id\
     WHERE i.is_active = 1\
     ORDER BY i.name COLLATE NOCASE\
  `).all();\
  return json(\{ items: result.results || [] \});\
\}\
\
async function saveInventoryRule(request, env, itemId) \{\
  const auth = await requireAdmin(request, env);\
  if (auth.error) return auth;\
  const b = await request.json().catch(() => (\{\}));\
  const target = b.target_stock === null || b.target_stock === "" ? null : Number(b.target_stock);\
  const buffer = Number(b.early_alert_buffer);\
  const enabled = b.is_enabled === false || b.is_enabled === 0 ? 0 : 1;\
  if ((target !== null && (!Number.isFinite(target) || target < 0)) ||\
      !Number.isFinite(buffer) || buffer < 0) \{\
    return json(\{ error: "Enter valid non-negative target stock and alert buffer." \}, 400);\
  \}\
  const item = await env.DB.prepare(\
    "SELECT id FROM inv_items WHERE id = ? AND is_active = 1"\
  ).bind(itemId).first();\
  if (!item) return json(\{ error: "Inventory item not found." \}, 404);\
  await env.DB.prepare(`\
    INSERT INTO inv_purchase_rules (item_id, target_stock, early_alert_buffer, is_enabled, updated_at)\
    VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)\
    ON CONFLICT(item_id) DO UPDATE SET\
      target_stock = excluded.target_stock,\
      early_alert_buffer = excluded.early_alert_buffer,\
      is_enabled = excluded.is_enabled,\
      updated_at = CURRENT_TIMESTAMP\
  `).bind(itemId, target, buffer, enabled).run();\
  await evaluateInventoryItem(env, itemId);\
  return json(\{ success: true \});\
\}\
\
async function getInventoryAlerts(request, env) \{\
  const auth = await requireAdmin(request, env);\
  if (auth.error) return auth.error;\
  const result = await env.DB.prepare(`\
    SELECT a.id, a.item_id, i.name AS item_name, i.unit,\
           a.alert_type, a.current_stock, a.threshold_stock, a.message,\
           a.status, a.created_at, a.updated_at\
      FROM inv_ai_alerts a JOIN inv_items i ON i.id = a.item_id\
     WHERE a.status = 'open'\
     ORDER BY CASE a.alert_type WHEN 'minimum_stock' THEN 0 ELSE 1 END,\
              a.updated_at DESC\
  `).all();\
  const lastRun = await env.DB.prepare(`\
    SELECT completed_at, items_checked FROM inv_monitor_runs\
     WHERE run_type = 'daily_safety_check' ORDER BY completed_at DESC LIMIT 1\
  `).first();\
  return json(\{ alerts: result.results || [], last_safety_check: lastRun || null \});\
\}\
\
async function acknowledgeInventoryAlert(request, env, alertId) \{\
  const auth = await requireAdmin(request, env);\
  if (auth.error) return auth.error;\
  const result = await env.DB.prepare(`\
    UPDATE inv_ai_alerts SET status = 'acknowledged', updated_at = CURRENT_TIMESTAMP\
     WHERE id = ? AND status = 'open'\
  `).bind(alertId).run();\
  if (!result.meta?.changes) return json(\{ error: "Open alert not found." \}, 404);\
  return json(\{ success: true \});\
\}\
\
\
// FULL AI PURCHASING WORKFLOW: command -> draft -> admin approval -> saved PO -> WhatsApp Cloud API\
async function aiCreateDraftFromCommand(request, env, user) \{\
  const body = await request.json().catch(() => (\{\}));\
  const command = safeText(body.command, 1000);\
  if (!command) return json(\{ error: "Enter a purchasing instruction." \}, 400);\
\
  // Resolve vendor deterministically from the saved vendor directory first.\
  // This avoids AI spelling/partial-name errors when a vendor already exists.\
  const vendorRows = await env.DB.prepare(`SELECT id,name,phone FROM inv_vendors ORDER BY name`).all();\
  const vendors = vendorRows.results || [];\
  const normalize = value => String(value || "").toLowerCase()\
    .replace(/[^\\p\{L\}\\p\{N\}]+/gu, " ").trim().replace(/\\s+/g, " ");\
  const normalizedCommand = normalize(command);\
  const vendorMatches = vendors.map(v => (\{ vendor:v, key:normalize(v.name) \}))\
    .filter(x => x.key && normalizedCommand.includes(x.key))\
    .sort((a,b) => b.key.length-a.key.length);\
  let vendor = vendorMatches.length ? vendorMatches[0].vendor : null;\
\
// Remove the selected vendor from the command before sending it to AI.\
// Vendor will be stored separately in the PO vendor field.\
let commandForAI = command;\
\
if (vendor?.name) \{\
  const escapedVendor = vendor.name.replace(\
    /[.*+?^$\{\}()|[\\]\\\\]/g, "\\\\$&"\
  );\
\
  commandForAI = commandForAI.replace(\
    new RegExp(\
      "\\\\s+(?:to|from|via|vendor|se)\\\\s+" +\
      escapedVendor +\
      "\\\\s*[.!?,;:-]*\\\\s*$",\
      "i"\
    ),\
    ""\
  ).trim();\
\}\
\
  let parsed = null;\
  if (env.AI && typeof env.AI.run === "function") \{\
    try \{\
      const result = await env.AI.run("@cf/meta/llama-3.1-8b-instruct-fp8", \{\
  messages: [\
    \{\
      role: "system",\
      content: `You are an intelligent Indian restaurant purchasing order parser.\
\
Convert the user's natural language, Hinglish, Hindi written in English letters, or English purchase command into structured JSON.\
\
RULES:\
1. Extract EVERY item mentioned. Never skip an item.\
2. Preserve the original order of items.\
3. Extract quantity and unit for each item.\
4. Understand quantities written before or after item names.\
5. Understand kg, kgs, kilogram, kilo, g, gram, litre, liter, pieces, pcs, packets and common quantity units.\
6. Understand Indian food names and common spelling mistakes.\
7. "dhai" in a food-order context may mean "dahi" (curd). Interpret it as Dahi when context clearly indicates a food product.\
8. Understand phrases such as "and", "aur", commas and natural sentence combinations as separate items.\
9. Understand vendor names after words like "to", "from", "via", "vendor".\
10. Do not treat vendor names as products.\
11. Do not invent missing quantities.\
12. If quantity is missing, return quantity:null.\
13. Do not invent products, vendors, rates, dates or delivery times.\
14. Return ONLY valid JSON. No explanation, markdown or text outside JSON.\
\
Required JSON:\
\{\
  "items": [\
    \{\
      "quantity": 30,\
      "unit": "kg",\
      "item": "Dahi"\
    \},\
    \{\
      "quantity": 2,\
      "unit": "kg",\
      "item": "Pindi Khoya"\
    \},\
    \{\
      "quantity": 1,\
      "unit": "kg",\
      "item": "Amul Butter"\
    \}\
  ],\
  "vendor": "Mother Dairy",\
  "delivery_date": null,\
  "delivery_time": null\
\}\
\
Example input:\
"Order 30kg dhai, 2kg Pindi Khoya and Amul butter 1 kg to Mother dairy"\
\
Correct interpretation:\
- Dahi: 30 kg\
- Pindi Khoya: 2 kg\
- Amul Butter: 1 kg\
- Vendor: Mother Dairy\
\
The example is illustrative. Extract the actual items and quantities from the user's current message, not the example.`\
    \},\
    \{\
      role: "user",\
      content: commandForAI\
    \}\
  ],\
  max_tokens: 1200,\
  temperature: 0\
\});\
      const raw = String(result?.response || result?.result || "").trim();\
      const match = raw.match(/\\\{[\\s\\S]*\\\}/);\
      if (match) parsed = JSON.parse(match[0]);\
    \} catch (e) \{ console.warn("AI extraction failed; using strict command parser", e); \}\
  \}\
\
  // Vendor identity from saved records always takes precedence over model output.\
  if (!vendor && parsed?.vendor) \{\
    const candidate = normalize(parsed.vendor);\
    const matches = vendors.map(v => (\{vendor:v,key:normalize(v.name)\}))\
      .filter(x => x.key && (x.key === candidate || x.key.includes(candidate) || candidate.includes(x.key)))\
      .sort((a,b) => b.key.length-a.key.length);\
    if (matches.length) vendor = matches[0].vendor;\
  \}\
  if (!parsed) \{\
    const m = command.match(/(?:order|buy|purchase)\\s+([0-9]+(?:\\.[0-9]+)?)\\s*([a-zA-Z]+)?\\s+(.+?)\\s+(?:from|via)\\s+(.+)$/i);\
    if (m) parsed = \{ items:[\{quantity:Number(m[1]),unit:m[2]||null,item:m[3]\}], vendor:m[4] \};\
  \}\
  if (!vendor) \{\
    return json(\{ error: "I could not match the vendor to your saved vendor list. Type the vendor's saved name exactly in the command." \}, 422);\
  \}\
 \
\
  // Accept valid AI results first. If AI output is incomplete,\
  // use the flexible fallback parser instead.\
  const aiItems = Array.isArray(parsed?.items) ? parsed.items : [];\
\
  let requestedItems = aiItems.map(x => (\{\
    item: safeText(x?.item || x?.name || x?.product, 120)\
      .replace(/[.,!?]+$/, ""),\
    quantity: Number(x?.quantity),\
    unit: safeText(x?.unit || "", 30) || null\
  \}));\
// Clean vendor name, order words and quantity from AI item names.\
if (vendor?.name) \{\
  const escapedVendor = vendor.name.replace(\
    /[.*+?^$\{\}()|[\\]\\\\]/g, "\\\\$&"\
  );\
\
  requestedItems = requestedItems.map(x => (\{\
    ...x,\
    item: x.item\
      .replace(new RegExp(escapedVendor, "ig"), " ")\
      .replace(/^\\s*(?:se|from|to|via)\\s+/i, "")\
      .replace(/\\s*[-\'96\'97]\\s*\\d+(?:\\.\\d+)?\\s*(?:kg|kgs|kilo|kilogram|g|gm|gram|l|ltr|litre|liter|ml|pcs|pc|piece|packet|pack|dozen|box|bottle|tin|bag)?\\s*$/i, "")\
      .trim()\
  \}));\
\}\
\
  const aiItemsValid = requestedItems.length > 0 &&\
    requestedItems.every(x =>\
      x.item && Number.isFinite(x.quantity) && x.quantity > 0\
    );\
\
  if (!aiItemsValid) \{\
    requestedItems = [];\
\
    let textCommand = command;\
\
    // Remove the saved vendor name from the command.\
    if (vendor?.name) \{\
      const escapedVendor = vendor.name.replace(\
        /[.*+?^$\{\}()|[\\]\\\\]/g, "\\\\$&"\
      );\
\
      textCommand = textCommand.replace(\
        new RegExp(\
          "\\\\s+(?:to|from|via|vendor)\\\\s+" +\
          escapedVendor + "\\\\s*$",\
          "i"\
        ),\
        ""\
      );\
    \}\
\
    // Remove common order words.\
    textCommand = textCommand.replace(\
      /^\\s*(?:please\\s+)?(?:order|buy|purchase|get|send)\\s+/i,\
      ""\
    );\
\
    // Separate items using common natural-language separators.\
    const parts = textCommand.split(\
      /[,;\\n]+|\\band\\b|\\baur\\b/gi\
    );\
\
    const unitPattern =\
      "kg|kgs|kilo|kilogram|kilograms|g|gm|gram|grams|" +\
      "l|ltr|litre|liter|litres|liters|ml|" +\
      "pcs|pc|piece|pieces|packet|packets|pack|" +\
      "dozen|box|boxes|bottle|bottles|tin|tins|bag|bags";\
\
    for (let part of parts) \{\
      part = part.trim().replace(/^[\\s:.-]+|[\\s:.-]+$/g, "");\
      if (!part) continue;\
\
      let match = null;\
      let item = "";\
      let quantity = 0;\
      let unit = null;\
\
      // Format: 2 kg Javitri / 4kg Oil\
      match = part.match(\
        new RegExp(\
          "^(\\\\d+(?:\\\\.\\\\d+)?)\\\\s*(" + unitPattern +\
          ")?\\\\s+(.+)$",\
          "i"\
        )\
      );\
\
      if (match) \{\
        quantity = Number(match[1]);\
        unit = match[2] || null;\
        item = match[3].trim();\
      \} else \{\
        // Format: Javitri 2 kg / Amul Butter 1kg\
        match = part.match(\
          new RegExp(\
            "^(.+?)\\\\s+(\\\\d+(?:\\\\.\\\\d+)?)\\\\s*(" +\
            unitPattern + ")?$",\
            "i"\
          )\
        );\
\
        if (match) \{\
          item = match[1].trim();\
          quantity = Number(match[2]);\
          unit = match[3] || null;\
        \}\
      \}\
\
      if (!item || !Number.isFinite(quantity) || quantity <= 0) \{\
        continue;\
      \}\
\
      // Normalize common unit variations.\
      if (unit) \{\
        const u = unit.toLowerCase();\
\
        if (["kg", "kgs", "kilo", "kilogram", "kilograms"].includes(u))\
          unit = "kg";\
        else if (["g", "gm", "gram", "grams"].includes(u))\
          unit = "g";\
        else if (["l", "ltr", "litre", "liter", "litres", "liters"].includes(u))\
          unit = "litre";\
        else if (u === "ml")\
          unit = "ml";\
        else if (["pc", "pcs", "piece", "pieces"].includes(u))\
          unit = "pcs";\
        else if (["packet", "packets", "pack"].includes(u))\
          unit = "packet";\
        else\
          unit = u;\
      \}\
\
      // Common spelling correction.\
      if (/^dhai$/i.test(item)) item = "Dahi";\
\
      requestedItems.push(\{\
        item: item,\
        quantity: quantity,\
        unit: unit\
      \});\
    \}\
  \}\
\
  if (!requestedItems.length) \{\
    return json(\{\
      error: "I could not identify the products and quantities. Please check that every product has a quantity."\
    \}, 422);\
  \}\
\
\
  const resolvedItems = [];\
  for (const requested of requestedItems) \{\
    let itemName = safeText(requested.item, 120)\
  .replace(/[.,!?]+$/, "");\
\
if (vendor?.name) \{\
  const escapedVendor = vendor.name.replace(\
    /[.*+?^$\{\}()|[\\]\\\\]/g, "\\\\$&"\
  );\
\
  // Remove vendor name wherever it appears in the item name.\
  itemName = itemName\
    .replace(\
      new RegExp(\
        "\\\\s*(?:to|from|via|vendor|se)?\\\\s*" +\
        escapedVendor +\
        "\\\\s*",\
        "ig"\
      ),\
      " "\
    )\
    .replace(/\\s+/g, " ")\
    .replace(/^[\\s,;:-]+|[\\s,;:-]+$/g, "")\
    .trim();\
\}\
    const quantity = requested.quantity == null ? null : Number(requested.quantity);\
    if (!itemName || quantity === null || !Number.isFinite(quantity) || quantity <= 0) \{\
      return json(\{ error: "Every requested item must have a valid quantity. Please correct the command." \}, 422);\
    \}\
    const invItem = await env.DB.prepare(`SELECT id,name,unit,current_stock,minimum_stock FROM inv_items WHERE name LIKE ? COLLATE NOCASE AND is_active=1 ORDER BY CASE WHEN name = ? COLLATE NOCASE THEN 0 ELSE 1 END LIMIT 1`).bind("%"+itemName+"%", itemName).first();\
    const rateProduct = await env.DB.prepare(`SELECT id,name,unit FROM inv_rate_products WHERE name LIKE ? COLLATE NOCASE ORDER BY CASE WHEN name = ? COLLATE NOCASE THEN 0 ELSE 1 END LIMIT 1`).bind("%"+itemName+"%", itemName).first();\
    // Allow products even when they do not exist in Inventory or Rate Comparison.\
const productName = invItem?.name || rateProduct?.name || itemName;\
    const unit = safeText(requested.unit || invItem?.unit || rateProduct?.unit || "Kg", 30);\
    const rateProductId = rateProduct?.id || null;\
    const latestRate = rateProductId ? await env.DB.prepare(`SELECT rate,rate_date FROM inv_vendor_rates WHERE product_id=? AND vendor_id=? ORDER BY rate_date DESC,created_at DESC,rowid DESC LIMIT 1`).bind(rateProductId,vendor.id).first() : null;\
    resolvedItems.push(\{inventory_item_id:invItem?.id||null,rate_product_id:rateProductId,item_name:productName,unit,quantity,rate:latestRate?Number(latestRate.rate):null,rate_date:latestRate?.rate_date||null\});\
  \}\
\
  const id = uid();\
  const orderDate = new Date().toISOString().slice(0,10);\
  const deliveryDate = safeText(parsed?.delivery_date || "", 20) || null;\
  const deliveryTime = safeText(parsed?.delivery_time || "", 40) || null;\
  const rateMissing = resolvedItems.some(x => x.rate === null);\
  const note = JSON.stringify(\{delivery_date:deliveryDate,delivery_time:deliveryTime,rate_missing:rateMissing\});\
  await env.DB.prepare(`INSERT INTO inv_ai_purchase_drafts (id,command,vendor_id,vendor_name,vendor_phone,order_date,status,created_by,whatsapp_status,notes) VALUES (?,?,?,?,?,?,'awaiting_approval',?,'not_sent',?)`).bind(id,command,vendor.id,vendor.name,vendor.phone,orderDate,user.id,note).run();\
  for (const item of resolvedItems) \{\
    await env.DB.prepare(`INSERT INTO inv_ai_purchase_draft_items (id,draft_id,inventory_item_id,rate_product_id,item_name,unit,quantity,rate,rate_date) VALUES (?,?,?,?,?,?,?,?,?)`).bind(uid(),id,item.inventory_item_id,item.rate_product_id,item.item_name,item.unit,item.quantity,item.rate,item.rate_date).run();\
  \}\
  return json(\{success:true,draft_id:id,status:"awaiting_approval",vendor:vendor.name,items:resolvedItems.map(x=>(\{item:x.item_name,quantity:x.quantity,unit:x.unit\})),item_count:resolvedItems.length,rate_missing:rateMissing,delivery_date:deliveryDate,delivery_time:deliveryTime,ai_used:!!env.AI\});\
\}\
\
async function aiListDrafts(request, env) \{\
  const auth = await requireAdmin(request,env); if(auth.error) return auth.error;\
  const drafts = await env.DB.prepare(`SELECT d.*, p.po_number AS po_number, (SELECT COUNT(*) FROM inv_ai_purchase_draft_items i WHERE i.draft_id=d.id) item_count FROM inv_ai_purchase_drafts d LEFT JOIN inv_purchase_orders p ON p.id=d.po_id ORDER BY d.created_at DESC LIMIT 100`).all();\
  const items = await env.DB.prepare(`SELECT * FROM inv_ai_purchase_draft_items WHERE draft_id IN (SELECT id FROM inv_ai_purchase_drafts ORDER BY created_at DESC LIMIT 100) ORDER BY rowid`).all();\
  return json(\{drafts:drafts.results||[],items:items.results||[]\});\
\}\
\
async function aiApproveDraft(request, env, draftId, user) \{\
  const draft = await env.DB.prepare(`SELECT * FROM inv_ai_purchase_drafts WHERE id=?`).bind(draftId).first();\
  if (!draft) return json(\{error:"Draft not found."\},404);\
  if (draft.status !== "awaiting_approval") return json(\{error:"Only drafts awaiting approval can be approved."\},409);\
  const itemsRes = await env.DB.prepare(`SELECT * FROM inv_ai_purchase_draft_items WHERE draft_id=? ORDER BY rowid`).bind(draftId).all();\
  const items = itemsRes.results || [];\
  if (!items.length || items.some(x=>!x.item_name || !Number.isFinite(Number(x.quantity)) || Number(x.quantity)<=0)) return json(\{error:"Every item must have a product name and positive quantity before approval."\},409);\
  \
// Automatically add new AI-ordered products to Inventory.\
for (const item of items) \{\
  const existingItem = await env.DB.prepare(\
    "SELECT id FROM inv_items WHERE name = ? COLLATE NOCASE AND is_active = 1 LIMIT 1"\
  ).bind(item.item_name).first();\
\
  let inventoryItemId = existingItem?.id || item.inventory_item_id || null;\
\
  if (!inventoryItemId) \{\
    inventoryItemId = uid();\
\
    await env.DB.prepare(`\
      INSERT INTO inv_items\
      (id, name, category, unit, opening_stock, current_stock, minimum_stock)\
      VALUES (?, ?, 'General', ?, 0, 0, 0)\
    `).bind(\
      inventoryItemId,\
      item.item_name,\
      item.unit || "Piece"\
    ).run();\
  \}\
\
  await env.DB.prepare(`\
    UPDATE inv_ai_purchase_draft_items\
    SET inventory_item_id = ?\
    WHERE id = ?\
  `).bind(inventoryItemId, item.id).run();\
\
  item.inventory_item_id = inventoryItemId;\
\}\
\
const payload = \{\
  vendor_id: draft.vendor_id,\
  order_date: draft.order_date,\
  tax_amount: 0,\
  items: items.map(x => (\{\
    name: x.item_name,\
    unit: x.unit,\
    quantity: x.quantity,\
    rate: x.rate === null || x.rate === undefined ? null : x.rate\
  \}))\
\};\
\
  const poResponse = await createPurchaseOrder(new Request("https://worker.local/api/admin/purchase-orders",\{method:"POST",headers:\{"Content-Type":"application/json"\},body:JSON.stringify(payload)\}),env,user);\
  const poData = await poResponse.json();\
  if (!poResponse.ok) return json(\{error:poData.error || "Could not create purchase order."\},poResponse.status);\
  await env.DB.prepare(`UPDATE inv_ai_purchase_drafts SET status='approved',po_id=?,approved_by=?,approved_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?`).bind(poData.id,user.id,draftId).run();\
  // Manual WhatsApp handoff: save the PO only. The browser opens the\
  // selected vendor chat with the exact fixed order message pre-filled.\
  // No WhatsApp Cloud API request is made in this workflow.\
  await env.DB.prepare(`UPDATE inv_purchase_orders SET status='pending' WHERE id=?`).bind(poData.id).run();\
  await env.DB.prepare(`UPDATE inv_ai_purchase_drafts SET whatsapp_status='not_sent',whatsapp_error=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?`).bind(draftId).run();\
  return json(\{success:true,po_id:poData.id,po_number:poData.po_number,whatsapp_open_required:true,vendor_phone:draft.vendor_phone\});\
\}\
\
async function aiRejectDraft(request, env, draftId) \{\
  const auth=await requireAdmin(request,env); if(auth.error) return auth.error;\
  const result=await env.DB.prepare(`UPDATE inv_ai_purchase_drafts SET status='rejected',updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='awaiting_approval'`).bind(draftId).run();\
  if(!result.meta?.changes) return json(\{error:"Draft not found or no longer awaiting approval."\},409);\
  return json(\{success:true\});\
\}\
\
async function api(request, env) \{\
\
  const url = new URL(request.url);\
\
  const path = url.pathname;\
\
  const method = request.method;\
\
 \
\
  if (method !== "GET" && method !== "HEAD") \{\
\
    const origin = request.headers.get("Origin");\
\
    if (origin && origin !== url.origin) \{\
\
      return json(\{ error: "Request origin not allowed." \}, 403);\
\
    \}\
\
  \}\
\
 \
\
  if (method === "POST" && path === "/api/auth/request-otp")\
\
    return requestOTP(request, env);\
\
 \
\
  if (method === "POST" && path === "/api/auth/verify-otp")\
\
    return verifyOTP(request, env);\
\
 \
\
  if (method === "POST" && path === "/api/auth/logout")\
\
    return logout(request, env);\
\
 \
\
  if (method === "GET" && path === "/api/auth/me") \{\
\
    const user = await getUser(request, env);\
\
    return json(\{ user: user && user.status === "active" ? user : null \});\
\
  \}\
\
 \
\
 \
\
  if (method === "GET" && path === "/api/admin/purchase-orders")\
\
    return listPurchaseOrders(request, env);\
\
 \
\
  if (method === "POST" && path === "/api/admin/purchase-orders") \{\
\
    const auth = await requireAdmin(request, env);\
\
    if (auth.error) return auth.error;\
\
    return createPurchaseOrder(request, env, auth.user);\
\
  \}\
\
 \
\
  const poReceiptMatch = path.match(/^\\/api\\/admin\\/purchase-orders\\/([^/]+)\\/receipts$/);\
\
  if (method === "POST" && poReceiptMatch) \{\
\
    const auth = await requireAdmin(request, env);\
\
    if (auth.error) return auth.error;\
\
    return createPurchaseReceipt(request, env, auth.user, poReceiptMatch[1]);\
\
  \}\
\
 \
\
  const poMatch = path.match(/^\\/api\\/admin\\/purchase-orders\\/([^/]+)$/);\
\
  if (method === "GET" && poMatch)\
\
    return getPurchaseOrder(request, env, poMatch[1]);\
\
 \
\
  if (method === "GET" && path === "/api/admin/purchase-rules")\
    return getInventoryRules(request, env);\
\
  const purchaseRuleMatch = path.match(/^\\/api\\/admin\\/purchase-rules\\/([^/]+)$/);\
  if (method === "PUT" && purchaseRuleMatch)\
    return saveInventoryRule(request, env, purchaseRuleMatch[1]);\
\
  if (method === "GET" && path === "/api/ai/alerts")\
    return getInventoryAlerts(request, env);\
\
  const alertAckMatch = path.match(/^\\/api\\/admin\\/ai\\/alerts\\/([^/]+)\\/acknowledge$/);\
  if (method === "POST" && alertAckMatch)\
    return acknowledgeInventoryAlert(request, env, alertAckMatch[1]);\
\
  if (method === "POST" && path === "/api/admin/ai/run-monitor") \{\
    const auth = await requireAdmin(request, env);\
    if (auth.error) return auth;\
    return json(\{ success: true, ...(await runInventorySafetyCheck(env)) \});\
  \}\
\
  if (method === "POST" && path === "/api/admin/ai/drafts/command") \{\
    const auth = await requireAdmin(request,env); if(auth.error) return auth;\
    return aiCreateDraftFromCommand(request,env,auth.user);\
  \}\
  if (method === "GET" && path === "/api/admin/ai/drafts") return aiListDrafts(request,env);\
  const aiDraftApprove = path.match(/^\\/api\\/admin\\/ai\\/drafts\\/([^/]+)\\/approve$/);\
  if (method === "POST" && aiDraftApprove) \{\
    const auth=await requireAdmin(request,env); if(auth.error) return auth;\
    return aiApproveDraft(request,env,aiDraftApprove[1],auth.user);\
  \}\
  const aiDraftReject = path.match(/^\\/api\\/admin\\/ai\\/drafts\\/([^/]+)\\/reject$/);\
  if (method === "POST" && aiDraftReject) return aiRejectDraft(request,env,aiDraftReject[1]);\
  const aiDraftMarkSent = path.match(/^\\/api\\/admin\\/ai\\/drafts\\/([^/]+)\\/mark-sent$/);\
  if (method === "POST" && aiDraftMarkSent) \{\
    const auth = await requireAdmin(request,env); if (auth.error) return auth.error;\
    const result = await env.DB.prepare(`UPDATE inv_ai_purchase_drafts SET status='sent_to_vendor',whatsapp_status='sent',whatsapp_error=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=? AND po_id IS NOT NULL AND status='approved' AND whatsapp_status='not_sent'`).bind(aiDraftMarkSent[1]).run();\
    if (!result.meta?.changes) return json(\{error:"Draft not found, not approved, or already marked as sent."\},409);\
    return json(\{success:true\});\
  \}\
\
  if (method === "GET" && path === "/api/dashboard")\
\
    return dashboard(request, env);\
\
    // RATE COMPARISON API ROUTES\
\
 \
\
  if (method === "GET" && path === "/api/rate-comparison")\
\
    return getRateComparison(request, env);\
\
 \
\
  if (method === "POST" && path === "/api/admin/rate-products")\
\
    return createRateProduct(request, env);\
\
 \
\
  const rateProductMatch = path.match(\
\
    /^\\/api\\/admin\\/rate-products\\/([^/]+)$/\
\
  );\
\
 \
\
  if (method === "PATCH" && rateProductMatch)\
\
    return updateRateProduct(request, env, rateProductMatch[1]);\
\
 \
\
  if (method === "POST" && path === "/api/admin/vendor-rates") \{\
\
    const auth = await requireAdmin(request, env);\
\
    if (auth.error) return auth;\
\
    return createVendorRate(request, env, auth.user);\
\
  \}\
\
    if (method === "GET" && path === "/api/admin/vendors")\
\
    return getVendors(request, env);\
\
 \
\
  if (method === "POST" && path === "/api/admin/vendors")\
\
    return addVendor(request, env);\
\
 \
\
  const vendorMatch = path.match(/^\\/api\\/admin\\/vendors\\/([^/]+)$/);\
\
 \
\
  if (method === "PATCH" && vendorMatch)\
\
    return editVendor(request, env, vendorMatch[1]);\
\
 \
\
  if (method === "DELETE" && vendorMatch)\
\
    return deleteVendor(request, env, vendorMatch[1]);\
\
 \
\
  if (method === "GET" && path === "/api/admin/users")\
\
    return adminUsers(request, env);\
\
 \
\
  const userUpdate = path.match(/^\\/api\\/admin\\/users\\/([^/]+)$/);\
\
  if (method === "PATCH" && userUpdate)\
\
    return updateUser(request, env, userUpdate[1]);\
\
 \
\
  if (method === "POST" && path === "/api/items") \{\
\
    const auth = await requireAdmin(request, env);\
\
    if (auth.error) return auth;\
\
    return createItem(request, env, auth.user);\
\
  \}\
\
 \
\
  const itemEdit = path.match(/^\\/api\\/items\\/([^/]+)$/);\
\
  if (method === "PATCH" && itemEdit) \{\
\
    const auth = await requireAdmin(request, env);\
\
    if (auth.error) return auth;\
\
    return editItem(request, env, itemEdit[1]);\
\
  \}\
\
 \
\
  if (method === "POST" && path === "/api/transactions") \{\
\
    const auth = await requireAdmin(request, env);\
\
    if (auth.error) return auth;\
\
    return stockTransaction(request, env, auth.user);\
\
  \}\
\
 \
\
  return json(\{ error: "API route not found." \}, 404);\
\
\}\
\
 \
\
const APP = String.raw`<!doctype html>\
\
<html lang="en">\
\
<head>\
\
<meta charset="utf-8">\
\
<meta name="viewport" content="width=device-width,initial-scale=1">\
\
<title>Inventory Management Portal</title>\
\
<style>\
\
:root\{\
\
  font-family:Inter,Arial,sans-serif;\
\
  color:#172B21;\
\
  background:#F4F7F4;\
\
\}\
\
*\{box-sizing:border-box\}\
\
body\{margin:0\}\
\
button,input,select,textarea\{font:inherit\}\
\
 \
\
header\{\
\
  background:#174B36;\
\
  color:white;\
\
  padding:16px 5%;\
\
  display:flex;\
\
  justify-content:space-between;\
\
  align-items:center;\
\
  gap:12px;\
\
\}\
\
header h1\{font-size:20px;margin:0\}\
\
 \
\
.wrap\{max-width:1200px;margin:28px auto;padding:0 18px\}\
\
.panel\{\
\
  background:white;\
\
  border:1px solid #E1EAE2;\
\
  border-radius:14px;\
\
  padding:20px;\
\
  margin-bottom:18px;\
\
  box-shadow:0 5px 20px #174B360A;\
\
\}\
\
.login\{max-width:430px;margin:8vh auto\}\
\
.muted\{color:#66756B;font-size:14px\}\
\
 \
\
input,select,textarea\{\
\
  width:100%;\
\
  padding:12px;\
\
  border:1px solid #D5E1D7;\
\
  border-radius:8px;\
\
  margin:6px 0 12px;\
\
  background:white;\
\
  color:#172B21;\
\
\}\
\
input:focus,select:focus,textarea:focus\{\
\
  outline:2px solid #A8D5B7;\
\
  border-color:#1F6B4A;\
\
\}\
\
 \
\
button\{\
\
  border:0;\
\
  border-radius:8px;\
\
  padding:11px 16px;\
\
  background:#1F6B4A;\
\
  color:white;\
\
  cursor:pointer;\
\
  font-weight:600;\
\
\}\
\
button:hover\{background:#174B36\}\
\
button.secondary\{background:#EAF4ED;color:#174B36\}\
\
button.danger\{background:#B42318\}\
\
button:disabled\{opacity:.5;cursor:not-allowed\}\
\
 \
\
.hidden\{display:none!important\}\
\
body.auth-checking #loginPanel \{\
\
  display: none !important;\
\
\}\
\
.grid\{\
\
  display:grid;\
\
  grid-template-columns:repeat(3,minmax(0,1fr));\
\
  gap:14px;\
\
\}\
\
.stat\{font-size:27px;font-weight:750;margin-top:8px;color:#174B36\}\
\
.tabs\{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px\}\
\
 \
\
table\{width:100%;border-collapse:collapse;min-width:650px\}\
\
th,td\{\
\
  text-align:left;\
\
  padding:11px;\
\
  border-bottom:1px solid #E8EEE9;\
\
  font-size:14px;\
\
\}\
\
th\{background:#EAF4ED;color:#174B36\}\
\
.tablewrap\{overflow:auto\}\
\
.low\{color:#B42318;font-weight:700\}\
\
 \
\
.formgrid\{\
\
  display:grid;\
\
  grid-template-columns:repeat(2,minmax(0,1fr));\
\
  gap:10px;\
\
\}\
\
footer\{text-align:center;color:#66756B;padding:25px\}\
\
#message\{margin:10px 0;color:#B42318\}\
\
.tag\{\
\
  display:inline-block;\
\
  padding:4px 8px;\
\
  border-radius:20px;\
\
  background:#EAF4ED;\
\
  color:#174B36;\
\
  font-size:12px;\
\
\}\
\
 \
\
.profile-wrap\{position:relative\}\
\
.profile-button\{\
\
  display:flex;\
\
  align-items:center;\
\
  gap:10px;\
\
  background:#1F6B4A;\
\
  color:white;\
\
  padding:8px 12px;\
\
  border:1px solid #4C896B;\
\
  border-radius:12px;\
\
  text-align:left;\
\
\}\
\
.avatar\{\
\
  width:38px;height:38px;border-radius:50%;\
\
  display:flex;align-items:center;justify-content:center;\
\
  background:#EAF4ED;color:#174B36;\
\
  font-size:17px;font-weight:800;flex-shrink:0;\
\
\}\
\
.profile-heading\{display:flex;flex-direction:column;gap:3px\}\
\
.profile-heading small\{color:#D5E8DC;font-size:12px\}\
\
.profile-menu\{\
\
  position:absolute;top:calc(100% + 10px);right:0;\
\
  width:260px;background:white;color:#172033;\
\
  border:1px solid #E0E8E1;border-radius:12px;\
\
  padding:14px;box-shadow:0 10px 30px #0002;z-index:100;\
\
\}\
\
.profile-detail\{\
\
  display:flex;align-items:center;gap:12px;\
\
  padding-bottom:14px;border-bottom:1px solid #E5EAE5;\
\
  margin-bottom:12px;\
\
\}\
\
.profile-detail div\{\
\
  display:flex;flex-direction:column;gap:4px;\
\
  min-width:0;overflow-wrap:anywhere;\
\
\}\
\
.profile-detail small\{color:#667085;font-size:12px\}\
\
.avatar-large\{width:46px;height:46px;font-size:20px\}\
\
.profile-action\{\
\
  width:100%;background:#EAF4ED;color:#174B36;text-align:left;\
\
\}\
\
.danger-text\{color:#B42318;background:#FEECEB\}\
\
 \
\
 \
\
.po-input\{min-width:78px;margin:3px 0;padding:9px\}\
\
.po-name-input\{min-width:150px\}\
\
.po-diff\{color:#B42318;font-weight:700;background:#FEECEB\}\
\
.po-ok\{color:#18794E;font-weight:700\}\
\
.po-status\{font-weight:700;text-transform:capitalize\}\
\
@media(max-width:700px)\{\
\
  .grid\{grid-template-columns:1fr\}\
\
  .formgrid\{grid-template-columns:1fr\}\
\
  header\{align-items:center;flex-direction:row;padding:14px 4%\}\
\
  header h1\{font-size:16px\}\
\
  .profile-button\{padding:6px 8px;gap:7px\}\
\
  .profile-heading strong\{font-size:12px\}\
\
  .profile-heading small\{font-size:11px\}\
\
  .avatar\{width:32px;height:32px\}\
\
  .wrap\{margin:16px auto\}\
\
\}\
\
 \
\
@media print\{\
\
  header,.no-print,footer\{display:none!important\}\
\
  body\{background:white\}\
\
  .panel\{box-shadow:none;border:0\}\
\
  .wrap\{max-width:none;margin:0\}\
\
  .tablewrap\{overflow:visible\}\
\
  table\{min-width:0\}\
\
  th,td\{font-size:10px;padding:6px\}\
\
\}\
\
\
/* ===== RESPONSIVE FIX: PC, TABLET & MOBILE ===== */\
\
html \{\
  width: 100%;\
  overflow-x: hidden;\
\}\
\
body \{\
  width: 100%;\
  max-width: 100%;\
  overflow-x: hidden;\
\}\
\
.wrap \{\
  width: 100%;\
  max-width: 1200px;\
  margin-left: auto;\
  margin-right: auto;\
\}\
\
.grid,\
.formgrid \{\
  width: 100%;\
  min-width: 0;\
\}\
\
.grid > *,\
.formgrid > * \{\
  min-width: 0;\
\}\
\
.panel \{\
  max-width: 100%;\
  min-width: 0;\
\}\
\
input,\
select,\
textarea \{\
  max-width: 100%;\
  min-width: 0;\
  font-size: 16px;\
\}\
\
button \{\
  min-height: 44px;\
  touch-action: manipulation;\
  white-space: normal;\
  overflow-wrap: anywhere;\
\}\
\
.tabs \{\
  width: 100%;\
  flex-wrap: wrap;\
\}\
\
.tablewrap,\
div[style*="overflow-x:auto"],\
div[style*="overflow-x: auto"] \{\
  max-width: 100%;\
  overflow-x: auto !important;\
  -webkit-overflow-scrolling: touch;\
\}\
\
table \{\
  max-width: 100%;\
\}\
\
img \{\
  max-width: 100%;\
\}\
\
/* ===== TABLET ===== */\
\
@media (max-width: 1024px) \{\
\
  .wrap \{\
    padding-left: 14px;\
    padding-right: 14px;\
    margin-top: 18px;\
  \}\
\
  .grid \{\
    grid-template-columns: repeat(2, minmax(0, 1fr));\
  \}\
\
  .formgrid \{\
    grid-template-columns: repeat(2, minmax(0, 1fr));\
  \}\
\
  header \{\
    flex-wrap: wrap;\
  \}\
\
  .panel \{\
    padding: 16px;\
  \}\
\
\}\
\
/* ===== MOBILE ===== */\
\
@media (max-width: 700px) \{\
\
  body \{\
    font-size: 15px;\
  \}\
\
  header \{\
    width: 100%;\
    flex-direction: column;\
    align-items: stretch;\
    gap: 12px;\
    padding: 14px;\
  \}\
\
  header h1 \{\
    font-size: 19px;\
    line-height: 1.35;\
    overflow-wrap: anywhere;\
  \}\
\
  .wrap \{\
    width: 100%;\
    margin: 12px auto;\
    padding: 0 10px;\
  \}\
\
  .grid,\
  .formgrid \{\
    grid-template-columns: minmax(0, 1fr) !important;\
    gap: 10px;\
  \}\
\
  .panel \{\
    padding: 14px;\
    margin-bottom: 12px;\
    border-radius: 12px;\
  \}\
\
  .tabs \{\
    display: flex;\
    flex-wrap: wrap;\
    gap: 7px;\
  \}\
\
  .tabs button \{\
    flex: 1 1 calc(50% - 7px);\
    min-width: 0;\
    padding: 11px 8px;\
    font-size: 13px;\
  \}\
\
  button \{\
    max-width: 100%;\
    min-height: 46px;\
  \}\
\
  input,\
  select,\
  textarea \{\
    width: 100%;\
    margin-top: 5px;\
    margin-bottom: 12px;\
    padding: 12px;\
  \}\
\
  .profile-wrap \{\
    max-width: 100%;\
  \}\
\
  .profile-button \{\
    width: 100%;\
    justify-content: flex-start;\
  \}\
\
  .profile-menu \{\
    width: min(280px, calc(100vw - 28px));\
    right: 0;\
  \}\
\
  .stat \{\
    font-size: 24px;\
    overflow-wrap: anywhere;\
  \}\
\
  .tablewrap,\
  div[style*="overflow-x:auto"],\
  div[style*="overflow-x: auto"] \{\
    width: 100%;\
    max-width: 100%;\
    overflow-x: auto !important;\
  \}\
\
  table \{\
    min-width: 600px;\
  \}\
\
  footer \{\
    padding: 18px 10px;\
  \}\
\
\}\
\
/* ===== SMALL MOBILE ===== */\
\
@media (max-width: 380px) \{\
\
  .wrap \{\
    padding-left: 8px;\
    padding-right: 8px;\
  \}\
\
  .panel \{\
    padding: 11px;\
  \}\
\
  header h1 \{\
    font-size: 17px;\
  \}\
\
  .tabs button \{\
    flex: 1 1 100%;\
  \}\
\
  button \{\
    padding: 10px;\
    font-size: 13px;\
  \}\
\
\}\
\
.export-overlay \{\
\
  position: fixed;\
\
  inset: 0;\
\
  z-index: 9999;\
\
  background: rgba(15, 35, 25, 0.55);\
\
  display: flex;\
\
  align-items: center;\
\
  justify-content: center;\
\
  padding: 18px;\
\
\}\
\
 \
\
.export-modal \{\
\
  background: #fff;\
\
  width: 100%;\
\
  max-width: 480px;\
\
  padding: 24px;\
\
  border-radius: 16px;\
\
  box-shadow: 0 20px 60px rgba(0,0,0,.2);\
\
\}\
\
.ai-review-modal \{\
  background: #fff;\
  width: 100%;\
  max-width: 820px;\
  max-height: 90vh;\
  overflow-y: auto;\
  padding: 24px;\
  border-radius: 16px;\
  box-shadow: 0 20px 60px rgba(0,0,0,.2);\
\}\
.ai-review-grid \{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; margin:16px 0; \}\
.ai-draft-actions \{ display:flex; flex-direction:row; align-items:center; justify-content:flex-start; flex-wrap:nowrap; gap:6px; min-width:260px; \}\
.ai-draft-actions button \{ white-space:nowrap; padding:8px 10px; font-size:12px; margin:0; \}\
.ai-draft-actions .ai-review-btn \{ background:#e8f2ec; color:#14532d; border:1px solid #b7d6c1; \}\
@media(max-width:900px)\{ .ai-draft-actions \{ flex-wrap:wrap; min-width:220px; \} \}\
.ai-review-field \{ padding:11px 12px; border:1px solid #e5e7eb; border-radius:10px; min-width:0; \}\
.ai-review-field small \{ display:block; color:#64748b; margin-bottom:4px; \}\
.ai-review-field strong \{ overflow-wrap:anywhere; \}\
@media(max-width:600px) \{ .ai-review-grid \{ grid-template-columns:1fr; \} \}\
\
\
 \
\
.export-option \{\
\
  display: flex;\
\
  align-items: flex-start;\
\
  gap: 12px;\
\
  padding: 14px;\
\
  margin: 12px 0;\
\
  border: 1px solid #d5e1d7;\
\
  border-radius: 10px;\
\
  cursor: pointer;\
\
\}\
\
 \
\
.export-option input \{\
\
  width: auto;\
\
  margin: 3px 0 0;\
\
\}\
\
 \
\
.export-option span \{\
\
  display: flex;\
\
  flex-direction: column;\
\
  gap: 5px;\
\
\}\
\
 \
\
.export-option small \{\
\
  color: #66756b;\
\
\}\
\
 \
\
.export-actions \{\
\
  display: flex;\
\
  justify-content: flex-end;\
\
  gap: 10px;\
\
  margin-top: 20px;\
\
  flex-wrap: wrap;\
\
\}\
\
 \
\
\
\
/* Persistent selected navigation styling */\
button[data-main-tab],\
button[data-order-subtab] \{\
  background: #ffffff !important;\
  color: #174B36 !important;\
  border: 1px solid #174B36 !important;\
  box-shadow: none !important;\
\}\
button[data-main-tab].active,\
button[data-order-subtab].active \{\
  background: #174B36 !important;\
  color: #ffffff !important;\
  border: 2px solid #174B36 !important;\
  box-shadow: inset 0 -4px 0 #000000 !important;\
  font-weight: 700 !important;\
\}\
\
\
/* ===== FINAL RESPONSIVE LAYOUT ===== */\
\
*,\
*::before,\
*::after \{\
  box-sizing: border-box;\
\}\
\
html,\
body \{\
  width: 100%;\
  max-width: 100%;\
  overflow-x: clip;\
\}\
\
.wrap \{\
  width: 100%;\
  max-width: 1200px;\
  margin-inline: auto;\
  padding-inline: 18px;\
\}\
\
.panel \{\
  width: 100%;\
  min-width: 0;\
\}\
\
.grid,\
.formgrid \{\
  width: 100%;\
  min-width: 0;\
\}\
\
.grid > *,\
.formgrid > * \{\
  min-width: 0;\
\}\
\
button \{\
  min-height: 44px;\
  max-width: 100%;\
  white-space: normal;\
  overflow-wrap: break-word;\
  line-height: 1.35;\
  touch-action: manipulation;\
\}\
\
/* MAIN NAVIGATION */\
.tabs \{\
  display: grid;\
  grid-template-columns: repeat(4, minmax(0, 1fr));\
  gap: 10px;\
  width: 100%;\
  align-items: stretch;\
\}\
\
.tabs button,\
button[data-main-tab],\
button[data-order-subtab] \{\
  width: 100%;\
  min-width: 0;\
  margin: 0;\
\}\
\
/* EVEN SPACING FOR ACTION BUTTON GROUPS */\
div[style*="display:flex"]:has(> button) \{\
  align-items: center;\
  min-width: 0;\
\}\
\
div[style*="display:flex"]:has(> button) > button \{\
  min-width: 0;\
  max-width: 100%;\
\}\
\
/* FORM ALIGNMENT */\
.formgrid \{\
  display: grid;\
  grid-template-columns: repeat(2, minmax(0, 1fr));\
  gap: 14px;\
\}\
\
input,\
select,\
textarea \{\
  width: 100%;\
  max-width: 100%;\
  min-width: 0;\
  font-size: 16px;\
\}\
\
/* TABLES */\
.tablewrap \{\
  width: 100%;\
  max-width: 100%;\
  overflow-x: auto;\
  -webkit-overflow-scrolling: touch;\
\}\
\
table \{\
  max-width: 100%;\
\}\
\
/* ===== TABLET ===== */\
@media (max-width: 1024px) \{\
\
  .wrap \{\
    padding-inline: 14px;\
  \}\
\
  .grid \{\
    grid-template-columns: repeat(2, minmax(0, 1fr));\
  \}\
\
  .tabs \{\
    grid-template-columns: repeat(3, minmax(0, 1fr));\
  \}\
\
  header \{\
    flex-wrap: wrap;\
  \}\
\}\
\
/* ===== MOBILE ===== */\
@media (max-width: 700px) \{\
\
  body \{\
    font-size: 15px;\
  \}\
\
  header \{\
    display: flex;\
    flex-direction: column;\
    align-items: stretch;\
    gap: 12px;\
    padding: 14px;\
  \}\
\
  header h1 \{\
    font-size: 19px;\
    line-height: 1.4;\
    overflow-wrap: anywhere;\
  \}\
\
  .wrap \{\
    padding-inline: 10px;\
    margin-top: 12px;\
  \}\
\
  .panel \{\
    padding: 14px;\
    margin-bottom: 12px;\
    border-radius: 12px;\
  \}\
\
  /* Equal two-column navigation */\
  .tabs \{\
    grid-template-columns: repeat(2, minmax(0, 1fr));\
    gap: 8px;\
  \}\
\
  .tabs button,\
  button[data-main-tab],\
  button[data-order-subtab] \{\
    width: 100%;\
    min-width: 0;\
    min-height: 46px;\
    padding: 10px 8px;\
    font-size: 13px;\
    text-align: center;\
  \}\
\
  /* Dashboard cards */\
  .grid \{\
    grid-template-columns: repeat(2, minmax(0, 1fr));\
    gap: 10px;\
  \}\
\
  /* Forms become single column */\
  .formgrid \{\
    grid-template-columns: minmax(0, 1fr);\
    gap: 8px;\
  \}\
\
  /* Button groups remain symmetrical */\
  div[style*="display:flex"]:has(> button) \{\
    display: flex;\
    flex-wrap: wrap;\
    gap: 8px;\
    width: 100%;\
  \}\
\
  div[style*="display:flex"]:has(> button) > button \{\
    flex: 1 1 calc(50% - 8px);\
    width: calc(50% - 8px);\
    min-height: 44px;\
    margin: 0;\
    font-size: 13px;\
    padding: 10px 8px;\
  \}\
\
  /* Single action button fills the row */\
  div[style*="display:flex"]:has(> button:only-child) > button \{\
    flex: 1 1 100%;\
    width: 100%;\
  \}\
\
  /* Login/profile */\
  .login \{\
    width: 100%;\
    max-width: 430px;\
    margin: 24px auto;\
  \}\
\
  .profile-wrap,\
  .profile-button \{\
    width: 100%;\
    max-width: 100%;\
  \}\
\
  .profile-menu \{\
    width: min(300px, calc(100vw - 28px));\
  \}\
\
  .stat \{\
    font-size: 23px;\
    overflow-wrap: anywhere;\
  \}\
\
  /* Table stays readable and scrolls inside its own area */\
  .tablewrap \{\
    width: 100%;\
    overflow-x: auto;\
  \}\
\
  table \{\
    min-width: 600px;\
  \}\
\
  /* AI review modal */\
  .ai-review-modal \{\
    width: 100%;\
    max-width: 100%;\
    padding: 14px;\
  \}\
\
  .ai-review-grid \{\
    grid-template-columns: minmax(0, 1fr);\
  \}\
\
  .ai-draft-actions \{\
    min-width: 0;\
    flex-wrap: wrap;\
  \}\
\
  .export-actions \{\
    display: flex;\
    flex-wrap: wrap;\
  \}\
\
\}\
\
/* ===== SMALL PHONES ===== */\
@media (max-width: 380px) \{\
\
  .wrap \{\
    padding-inline: 8px;\
  \}\
\
  .panel \{\
    padding: 11px;\
  \}\
\
  header h1 \{\
    font-size: 17px;\
  \}\
\
  .grid \{\
    grid-template-columns: minmax(0, 1fr);\
  \}\
\
  .tabs \{\
    grid-template-columns: repeat(2, minmax(0, 1fr));\
    gap: 6px;\
  \}\
\
  .tabs button \{\
    font-size: 12px;\
    padding: 9px 6px;\
  \}\
\
  button \{\
    font-size: 13px;\
    padding: 10px 8px;\
  \}\
\}\
\
/* ===== DESKTOP RESTORE ===== */\
@media (min-width: 1025px) \{\
\
  .wrap \{\
    padding-inline: 18px;\
  \}\
\
  .tabs \{\
    grid-template-columns: repeat(4, minmax(0, 1fr));\
  \}\
\
  .grid \{\
    grid-template-columns: repeat(3, minmax(0, 1fr));\
  \}\
\
  .formgrid \{\
    grid-template-columns: repeat(2, minmax(0, 1fr));\
  \}\
\}\
\
\
</style>\
\
</head>\
\
<body class="auth-checking">\
\
<header>\
\
  <h1>Inventory Management Portal</h1>\
\
 \
\
  <div id="profileWrap" class="profile-wrap hidden">\
\
    <button\
\
      id="profileButton"\
\
      class="profile-button"\
\
      type="button"\
\
      onclick="toggleProfile()"\
\
    >\
\
      <span id="profileAvatar" class="avatar">U</span>\
\
 \
\
      <span class="profile-heading">\
\
        <strong id="profileName">User</strong>\
\
        <small id="profileRole">Partner</small>\
\
      </span>\
\
 \
\
      <span aria-hidden="true">\uc0\u8964 </span>\
\
    </button>\
\
 \
\
    <div id="profileMenu" class="profile-menu hidden">\
\
      <div class="profile-detail">\
\
        <span id="profileAvatarLarge" class="avatar avatar-large">U</span>\
\
 \
\
        <div>\
\
          <strong id="profileMenuName">User</strong>\
\
          <small id="profileEmail"></small>\
\
          <small id="profileMenuRole"></small>\
\
        </div>\
\
      </div>\
\
 \
\
      <button\
\
        class="profile-action danger-text"\
\
        onclick="logout()"\
\
      >\
\
        Sign Out\
\
      </button>\
\
    </div>\
\
  </div>\
\
</header>\
\
 \
\
 \
\
<main class="wrap">\
\
<section id="loginPanel" class="panel login">\
\
  <div id="emailStep">\
\
    <h2>Welcome Back</h2>\
\
    <p class="muted">Enter your full name and email address to continue.</p>\
\
 \
\
    <label>Full Name</label>\
\
    <input\
\
      id="fullName"\
\
      type="text"\
\
      placeholder="Enter your full name"\
\
      autocomplete="name"\
\
      maxlength="100"\
\
    >\
\
 \
\
    <label>Email Address</label>\
\
    <input\
\
      id="email"\
\
      type="email"\
\
      placeholder="name@example.com"\
\
      autocomplete="email"\
\
    >\
\
 \
\
    <button type="button" id="sendBtn" onclick="sendOTP()">Continue</button>\
\
  </div>\
\
 \
\
  <div id="otpStep" class="hidden">\
\
    <h2>Verify Your Email</h2>\
\
    <p class="muted">Enter the 6-digit OTP sent to your email address.</p>\
\
 \
\
    <label>Verification Code</label>\
\
    <input\
\
      id="otp"\
\
      inputmode="numeric"\
\
      maxlength="6"\
\
      placeholder="Enter 6-digit OTP"\
\
    >\
\
 \
\
    <button onclick="verifyOTP()">Verify & Login</button>\
\
 \
\
    <p id="resendTimer" style="font-size:13px;color:#667085;margin:10px 0;">\
\
      You can request another OTP in 30 seconds.\
\
    </p>\
\
 \
\
    <button\
\
      id="resendBtn"\
\
      class="secondary"\
\
      onclick="sendOTP()"\
\
      disabled\
\
    >\
\
      Resend OTP (30s)\
\
    </button>\
\
 \
\
    <button class="secondary" onclick="backToEmail()">\
\
      Change Email Address\
\
    </button>\
\
  </div>\
\
 \
\
  <p id="loginMessage"></p>\
\
</section>\
\
<section id="sessionRecoveryPanel" class="hidden">\
  <div class="panel" style="max-width:560px;margin:32px auto">\
    <h2>Connection problem</h2>\
    <p class="muted">We could not verify your saved session right now. Your login has not been cleared. Check your connection and try again.</p>\
    <button type="button" onclick="start()">Try Again</button>\
  </div>\
</section>\
\
<section id="appPanel" class="hidden">\
\
<div class="tabs no-print">\
\
<button data-main-tab="dashboard" onclick="showTab('dashboard')">Dashboard</button>\
\
<button id="aiPurchasingNav" data-main-tab="aiPurchasing" class="secondary hidden" onclick="showTab('aiPurchasing')">AI Purchasing</button>\
<button id="rateComparisonNav" data-main-tab="rates" class="secondary hidden" onclick="showTab('rates')">Rate Comparison</button>\
\
\
<button data-main-tab="team" class="secondary" onclick="showTab('team')">Team Profiles</button>\
\
<button\
\
  id="placeOrderNav"\
  data-main-tab="placeOrder"\
  class="secondary hidden"\
\
  onclick="showTab('placeOrder')"\
\
>\
\
    Add Vendor\
\
</button>\
\
<button\
  id="purchaseOrdersNav"\
  data-main-tab="purchaseOrders"\
  class="secondary hidden"\
  onclick="showTab('purchaseOrders')"\
>\
  Purchase Orders\
</button>\
\
 \
\
<button class="secondary" type="button" onclick="openExportDialog()">\
\
  Print\
\
</button>\
\
<button class="danger" onclick="logout()">Logout</button>\
\
</div>\
\
 \
\
<div id="exportDialog" class="export-overlay hidden">\
\
  <div class="export-modal">\
\
    <h2>Download Data</h2>\
\
    <p class="muted">Select which data you want to download as a CSV file.</p>\
\
 \
\
    <label class="export-option">\
\
      <input type="radio" name="exportType" value="inventory" checked>\
\
      <span>\
\
        <strong>Inventory Dashboard</strong>\
\
        <small>Inventory items and stock transactions</small>\
\
      </span>\
\
    </label>\
\
 \
\
    <label id="rateExportOption" class="export-option">\
\
      <input type="radio" name="exportType" value="rates">\
\
      <span>\
\
        <strong>Rate Comparison</strong>\
\
        <small>Products, vendors and latest saved rates</small>\
\
      </span>\
\
    </label>\
\
 \
\
    <div class="export-actions">\
\
      <button type="button" class="secondary" onclick="closeExportDialog()">Cancel</button>\
\
      <button type="button" id="exportDownloadBtn" onclick="downloadSelectedExcel()">\
\
        Download CSV\
\
      </button>\
\
    </div>\
\
    <p id="exportMessage" class="muted"></p>\
\
  </div>\
\
</div>\
\
 \
\
<section id="dashboardTab">\
\
<div class="grid">\
\
<div class="panel"><div class="muted">Total active items</div><div class="stat" id="totalItems">0</div></div>\
\
<div class="panel"><div class="muted">Low-stock items</div><div class="stat" id="lowStock">0</div></div>\
\
<div class="panel"><div class="muted">Your access</div><div class="stat" id="roleLabel">Viewer</div></div>\
\
</div>\
\
 \
\
<div id="adminArea" class="hidden">\
\
<div class="panel">\
\
<h2>Add Inventory Item</h2>\
\
<form onsubmit="event.preventDefault(); addItem();">\
\
  <div class="formgrid">\
\
    <div><label>Item name</label><input id="itemName" placeholder="e.g. Rice" required></div>\
\
    <div><label>Category</label><input id="itemCategory" placeholder="e.g. Grocery" required></div>\
\
    <div><label>Unit</label><input id="itemUnit" placeholder="Kg, Litre, Piece" required></div>\
\
    <div><label>Opening stock</label><input id="openingStock" type="number" min="0" step="0.01" value="0" required></div>\
\
    <div><label>Minimum stock alert</label><input id="minimumStock" type="number" min="0" step="0.01" value="0" required></div>\
\
  </div>\
\
  <button type="submit">Add item</button>\
\
</form>\
 </div>\
 \
<div class="panel">\
\
<h2>Receive / Issue / Adjust Stock</h2>\
\
<form onsubmit="event.preventDefault(); saveTransaction();">\
\
  <div class="formgrid">\
\
    <div>\
      <label>Inventory item</label>\
      <select id="transactionItem" required></select>\
    </div>\
\
    <div>\
      <label>Transaction type</label>\
      <select id="transactionType" required>\
        <option value="received">Received</option>\
        <option value="issued">Issued</option>\
        <option value="adjustment">Adjustment (+/-)</option>\
      </select>\
    </div>\
\
    <div>\
      <label>Quantity</label>\
      <input id="transactionQty" type="number" step="0.01" placeholder="Enter quantity" required>\
    </div>\
\
    <div>\
      <label>Date</label>\
      <input id="transactionDate" type="date" required>\
    </div>\
\
  </div>\
\
  <label>Notes</label>\
  <input id="transactionNotes" placeholder="Optional note">\
\
  <button type="submit">Save transaction</button>\
\
</form>\
</div>\
<div class="panel">\
\
<h2>Registered Users</h2>\
\
<div class="tablewrap"><table><thead><tr><th>Name</th><th>Email</th><th>Joined</th><th>Status</th><th>Action</th></tr></thead><tbody id="usersBody"></tbody></table></div>\
\
</div>\
\
</div>\
\
 \
\
<div class="panel">\
\
<div style="display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap">\
\
<h2>Inventory Records</h2><div style="display:flex;gap:8px;flex-wrap:wrap"><button type="button" class="secondary no-print" data-refresh-action="dashboard" onclick="runPortalRefresh('dashboard', this)">Refresh</button><button class="secondary no-print" onclick="window.print()">Print inventory</button></div>\
\
</div>\
\
<div class="tablewrap"><table><thead><tr><th>Item</th><th>Category</th><th>Unit</th><th>Opening</th><th>Available</th><th>Minimum</th><th>Status</th><th class="adminColumn">Edit</th></tr></thead><tbody id="itemsBody"></tbody></table></div>\
\
</div>\
\
 \
\
<div class="panel">\
\
<div style="display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap">\
\
<h2>Stock Transactions</h2><button class="secondary no-print" onclick="window.print()">Print records</button>\
</div>\
<label for="transactionItemSearch">Search Transactions by Item Name</label>\
<input id="transactionItemSearch" type="search" placeholder="Type an item name to see its transactions" autocomplete="off" style="max-width:520px" oninput="filterTransactions()">\
<p id="transactionsSearchSummary" class="muted" aria-live="polite">Showing all transactions.</p>\
<div class="tablewrap"><table><thead><tr><th>Date</th><th>Time</th><th>Item</th><th>Type</th><th>Unit</th><th>Quantity / Change</th><th>Balance after</th><th>Notes</th></tr></thead><tbody id="transactionsBody"></tbody></table></div>\
\
</div>\
\
</section>\
\
<section id="aiPurchasingTab" class="hidden">\
  <div class="panel">\
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">\
      <div><h2>AI Purchasing Assistant</h2><p class="muted">AI purchase drafting, admin approval, inventory monitoring and vendor WhatsApp workflow.</p></div>\
      <button id="refreshAIPurchasingBtn" type="button" class="secondary" onclick="runPortalRefresh('ai', this)">Refresh</button>\
    </div>\
    <div class="grid">\
      <div class="panel"><div class="muted">Open alerts</div><div class="stat" id="aiOpenAlerts">0</div></div>\
      <div class="panel"><div class="muted">Last daily safety check</div><div id="aiLastCheck" class="stat" style="font-size:16px">Not run yet</div></div>\
    </div>\
    <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">\
      <h3 style="margin-right:auto">Inventory alerts</h3>\
      <button id="runAIMonitorBtn" type="button" class="secondary hidden" onclick="runAIMonitorNow()">Run safety check now</button>\
    </div>\
    <div class="tablewrap"><table><thead><tr><th>Item</th><th>Alert</th><th>Current stock</th><th>Alert threshold</th><th>Message</th><th>Action</th></tr></thead><tbody id="aiAlertsBody"><tr><td colspan="6">Loading...</td></tr></tbody></table></div>\
  </div>\
  <div class="panel">\
    <h3>Per-item purchasing rules</h3>\
    <p class="muted">Set target stock and an early-warning buffer separately for each item. The buffer does not change the minimum stock.</p>\
    <div class="tablewrap"><table><thead><tr><th>Item</th><th>Current stock</th><th>Minimum stock</th><th>Early alert buffer</th><th>Target stock</th><th>Enabled</th><th>Action</th></tr></thead><tbody id="aiRulesBody"><tr><td colspan="7">Loading...</td></tr></tbody></table></div>\
  </div>\
  <div class="panel">\
    <h3>AI Purchase Command</h3>\
    <p class="muted"> The assistant creates a draft only; no order is sent before admin approval.</p>\
    <textarea id="aiPurchaseCommand" rows="3" placeholder="Enter your purchasing instruction..."></textarea>\
    <button type="button" onclick="submitAIPurchaseCommand()">Create Purchase Draft</button>\
    <div id="aiCommandResult" class="muted" style="margin-top:10px"></div>\
  </div>\
  <div class="panel">\
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap"><h3>Approval Centre & Purchase Inbox</h3><button id="refreshAIDraftsBtn" type="button" class="secondary" onclick="runPortalRefresh('drafts', this)">Refresh drafts</button></div>\
    <div class="tablewrap"><table style="min-width:950px"><thead><tr><th>Created</th><th>Vendor</th><th>Product</th><th>Quantity</th><th>Rate</th><th>Status</th><th>WhatsApp</th><th style="min-width:270px">Action</th></tr></thead><tbody id="aiDraftsBody"><tr><td colspan="8">Loading drafts...</td></tr></tbody></table></div>\
    <p class="muted">Approval saves the PO into the existing Purchase Order system and opens the selected vendor chat with the exact fixed order message pre-filled. Review the message and press Send in WhatsApp. After sending, return here and mark the order as sent.</p>\
  </div>\
  <div class="panel">\
    <h3>Monitoring & automation</h3>\
    <p>Inventory alerts are evaluated after stock updates and during the daily 6:00 AM IST safety check. Suggested quantities account for current stock, configured target stock and outstanding quantities. The assistant never records goods as received automatically; actual receiving remains a manual step in Order Information \uc0\u8594  Order Received.</p>\
  </div>\
</section>\
\
<div id="aiDraftReviewDialog" class="export-overlay hidden">\
  <div class="ai-review-modal" role="dialog" aria-modal="true" aria-labelledby="aiDraftReviewTitle">\
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px">\
      <h2 id="aiDraftReviewTitle">Review Purchase Draft</h2>\
      <button type="button" class="secondary" onclick="closeAIDraftReview()">Close</button>\
    </div>\
    <div id="aiDraftReviewContent"></div>\
    <div style="display:flex;justify-content:flex-end;gap:10px;flex-wrap:wrap;margin-top:18px">\
      <button type="button" class="secondary" onclick="closeAIDraftReview()">Close</button>\
    </div>\
  </div>\
</div>\
\
<section id="placeOrderTab" class="hidden">\
  <div id="poVendorTab">\
  <div class="panel">\
\
    <h2>Vendors Details</h2>\
\
    <form onsubmit="event.preventDefault(); saveVendor();">\
\
      <label>Vendor Name</label>\
      <input id="vendorNameInput" placeholder="Enter vendor name" required>\
\
      <label>WhatsApp Number</label>\
      <input id="vendorPhoneInput" type="tel" maxlength="10" placeholder="10-digit mobile number" required>\
\
      <button id="vendorSaveBtn" type="submit">Add Vendor</button>\
\
      <button id="vendorCancelBtn" class="secondary hidden" type="button" onclick="cancelVendorEdit()">Cancel</button>\
\
    </form>\
\
    <div class="tablewrap" style="margin-top:18px"><table><thead><tr><th>Vendor</th><th>Phone</th><th>Actions</th></tr></thead><tbody id="vendorsBody"></tbody></table></div>\
\
  </div>\
  </div>\
</section>\
\
<section id="purchaseOrdersTab" class="hidden">\
  <div class="panel no-print">\
    <div class="tabs">\
      <button type="button" data-order-subtab="history" onclick="showOrderSubTab('history')">Purchase Order History</button>\
      <button type="button" data-order-subtab="receive" class="secondary" onclick="showOrderSubTab('receive')">Order Received</button>\
    </div>\
  </div>\
\
  <div id="poHistoryTab" class="hidden">\
\
    <div class="panel">\
\
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap"><h2>Purchase Order History</h2><button type="button" class="secondary no-print" onclick="runPortalRefresh('history', this)">Refresh</button></div>\
\
      <div class="tablewrap"><table><thead><tr><th>PO Number</th><th>Ordered Date</th><th>Vendor</th><th>Items</th><th>Grand Total</th><th>Status</th><th>Action</th></tr></thead><tbody id="purchaseOrdersBody"></tbody></table></div>\
\
    </div>\
\
  </div>\
\
  <div id="poReceiveTab" class="hidden">\
\
    <div class="panel">\
\
      <h2>Order Received</h2>\
\
      <p class="muted">Select a saved Purchase Order. Ordered details will be filled automatically. Enter only the quantity and price actually received.</p>\
\
      <label>Select Purchase Order</label><select id="receivePOSelect" onchange="loadSelectedPurchaseOrder()"><option value="">Select saved PO</option></select>\
\
      <div id="receivePOInfo" class="muted"></div>\
\
      <div id="receivePOContent" class="hidden">\
\
        <label>Order Received Date</label><input id="receivedDate" type="date">\
\
        <h3>1. Ordered Information</h3>\
\
        <div class="tablewrap"><table><thead><tr><th>Sr. No.</th><th>Items Name</th><th>Qty</th><th>Price (\uc0\u8377 )</th><th>Total (\u8377 )</th></tr></thead><tbody id="orderedInfoBody"></tbody></table></div>\
\
        <h3 style="margin-top:24px">2. Order Received Information</h3>\
\
        <div class="tablewrap"><table style="min-width:760px"><thead><tr><th>Sr. No.</th><th>Items Name</th><th>Qty Received</th><th>Price (\uc0\u8377 )</th><th>Total (\u8377 )</th><th>Remaining</th></tr></thead><tbody id="receivedInfoBody"></tbody></table></div>\
\
        <div class="formgrid" style="margin-top:16px">\
\
          <div><label>Tax Amount (\uc0\u8377 ) for this receipt</label><input id="receivedTax" type="number" min="0" step="0.01" value="0" oninput="updateReceivedTotals()"></div>\
\
          <div><label>Received Grand Total (\uc0\u8377 )</label><input id="receivedGrandTotal" readonly value="0.00"></div>\
\
        </div>\
\
        <button type="button" id="saveReceiptBtn" class="no-print" onclick="savePurchaseReceipt()">Save Received Information</button>\
\
        <details class="no-print" style="display:inline-block;position:relative;margin:10px 0">\
          <summary style="display:inline-block;cursor:pointer;background:#EAF4ED;color:#174B36;padding:11px 16px;border-radius:8px;font-weight:600">Print</summary>\
          <div style="display:flex;gap:8px;flex-wrap:wrap;background:#fff;border:1px solid #D5E1D7;border-radius:10px;padding:10px;margin-top:8px">\
            <button type="button" class="secondary" onclick="printSelectedPurchaseOrder()">Print Purchase Order</button>\
            <button type="button" class="secondary" onclick="printSelectedPurchaseOrder()">Download PDF (Save as PDF)</button>\
          </div>\
        </details>\
\
        <div id="receiptHistory" style="margin-top:22px"></div>\
        <div id="poVariationReport" class="hidden" style="margin-top:22px"></div>\
\
      </div>\
\
    </div>\
\
  </div>\
</section>\
\
<section id="ratesTab" class="panel hidden">\
\
  <h2>Rate Comparison</h2>\
\
  <p class="muted">Compare product prices across vendors and track rate changes.</p>\
\
 \
\
  <div id="rateAdminForms">\
\
 \
\
    <div class="panel">\
\
      <h3>Add Product / Existing Rate</h3>\
\
      <form onsubmit="saveRateProduct(event)">\
\
        <div class="grid">\
\
          <div>\
\
            <label>Product Name</label>\
\
            <input id="rateProductName" required placeholder="e.g. Sugar">\
\
          </div>\
\
          <div>\
\
            <label>Unit</label>\
\
            <input id="rateProductUnit" value="Kg" required>\
\
          </div>\
\
          <div>\
\
            <label>Existing Rate (\uc0\u8377 )</label>\
\
            <input id="rateExistingRate" type="number" min="0" step="0.01" placeholder="Enter existing rate">\
\
          </div>\
\
        </div>\
\
        <input type="hidden" id="rateProductEditId">\
\
        <button type="submit" id="rateProductSaveBtn">Save Product</button>\
\
        <button type="button" onclick="resetRateProductForm()">Cancel</button>\
\
      </form>\
\
    </div>\
\
 \
\
    <div class="panel">\
\
      <h3>Add Vendor Rate</h3>\
\
      <form onsubmit="saveVendorRate(event)">\
\
        <div class="grid">\
\
          <div>\
\
            <label>Select Product</label>\
\
            <select id="rateQuoteProduct" required>\
\
              <option value="">Select Product</option>\
\
            </select>\
\
          </div>\
\
          <div>\
\
            <label>Select Vendor</label>\
\
            <select id="rateQuoteVendor" required>\
\
              <option value="">Select Vendor</option>\
\
            </select>\
\
          </div>\
\
          <div>\
\
            <label>New Rate (\uc0\u8377 )</label>\
\
            <input id="rateQuoteAmount" type="number" min="0" step="0.01" required>\
\
          </div>\
\
          <div>\
\
            <label>Rate Date</label>\
\
            <input id="rateQuoteDate" type="date" required>\
\
          </div>\
\
          <div>\
\
            <label>Notes (Optional)</label>\
\
            <input id="rateQuoteNotes" placeholder="Optional notes">\
\
          </div>\
\
        </div>\
\
        <button type="submit">Save Vendor Rate</button>\
\
      </form>\
\
    </div>\
\
 \
\
  </div>\
\
 \
\
  <div class="panel">\
\
    <h3>Vendor Rate Comparison</h3>\
\
    <p class="muted">Latest saved rate of each vendor is displayed against the existing rate.</p>\
\
    <button type="button" class="secondary" data-refresh-action="rates" onclick="runPortalRefresh('rates', this)">Refresh Rates</button>\
\
    <button type="button" onclick="downloadRateCSV()">Download Excel (CSV)</button>\
\
    <div id="rateComparisonMatrix" style="overflow-x:auto;margin-top:15px;">\
\
      <p class="muted">Loading comparison...</p>\
\
    </div>\
\
  </div>\
\
 \
\
  <div class="panel">\
\
    <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap"><h3>Product List & Existing Rates</h3><button type="button" class="secondary" data-refresh-action="products" onclick="runPortalRefresh('products', this)">Refresh Product List</button></div>\
\
    <div id="rateProductsTable" style="overflow-x:auto;">\
\
      <p class="muted">Loading products...</p>\
\
    </div>\
\
  </div>\
\
 \
\
  <div class="panel">\
\
    <h3>Rate History</h3>\
\
    <div id="rateHistoryTable" style="overflow-x:auto;">\
\
      <p class="muted">Loading rate history...</p>\
\
    </div>\
\
  </div>\
\
</section>\
\
<section id="teamTab" class="panel hidden">\
\
\
<h2>Team Profiles</h2>\
\
<div class="grid">\
\
<div class="panel" style="text-align:center;">\
\
  <h3>Ajay Kumar Gupta</h3>\
\
</div>\
\
<div class="panel">\
  <div class="muted">Photo placeholder</div>\
  <h3>Team Member 2</h3>\
  <p class="muted">Designation will be added later.</p>\
</div>\
\
<div class="panel">\
  <div class="muted">Photo placeholder</div>\
  <h3>Team Member 3</h3>\
  <p class="muted">Designation will be added later.</p>\
</div>\
\
</div>\
\
\
</section>\
\
</section>\
\
</main>\
\
<footer>Inventory Management Portal</footer>\
\
 \
\
<script>\
\
let currentUser = null;\
\
let dashboardData = null;\
\
 \
\
const el = id => document.getElementById(id);\
\
const msg = (text, bad = true) => \{\
\
  el("loginMessage").textContent = text;\
\
  el("loginMessage").style.color = bad ? "#b42318" : "#067647";\
\
\};\
\
async function api(path, options = \{\}) \{\
\
  const response = await fetch(path, \{\
\
    credentials: "same-origin",\
\
    ...options,\
\
    cache: options.cache || "no-store",\
\
    headers: \{\
\
      "Content-Type": "application/json",\
\
      ...(options.headers || \{\})\
\
    \}\
\
  \});\
\
 \
\
  const data = await response.json().catch(() => (\{\}));\
\
 \
\
  if (!response.ok) \{\
\
    throw new Error(data.error || "Request failed.");\
\
  \}\
\
 \
\
  return data;\
\
\}\
\
 \
\
let resendTimerInterval = null;\
\
 \
\
function startResendCountdown(seconds = 30) \{\
\
  const resendBtn = el("resendBtn");\
\
  const timerText = el("resendTimer");\
\
 \
\
  if (resendTimerInterval) \{\
\
    clearInterval(resendTimerInterval);\
\
  \}\
\
 \
\
  let remaining = seconds;\
\
 \
\
  resendBtn.disabled = true;\
\
  resendBtn.textContent = "Resend OTP (" + remaining + "s)";\
\
  timerText.textContent =\
\
    "You can request another OTP in " + remaining + " seconds.";\
\
 \
\
  resendTimerInterval = setInterval(function() \{\
\
    remaining--;\
\
 \
\
    if (remaining <= 0) \{\
\
      clearInterval(resendTimerInterval);\
\
      resendTimerInterval = null;\
\
 \
\
      resendBtn.disabled = false;\
\
      resendBtn.textContent = "Resend OTP";\
\
      timerText.textContent =\
\
        "You can now request a new OTP.";\
\
      return;\
\
    \}\
\
 \
\
    resendBtn.textContent = "Resend OTP (" + remaining + "s)";\
\
    timerText.textContent =\
\
      "You can request another OTP in " + remaining + " seconds.";\
\
  \}, 1000);\
\
\}\
\
 \
\
async function sendOTP() \{\
\
  const email = el("email").value.trim().toLowerCase();\
\
  const name = el("fullName").value.trim();\
\
 \
\
  if (name.length < 2) \{\
\
    return msg("Please enter your full name.");\
\
  \}\
\
 \
\
  if (!email) \{\
\
    return msg("Please enter your email address.");\
\
  \}\
\
 \
\
  const resendBtn = el("resendBtn");\
\
  const isResend = !el("otpStep").classList.contains("hidden");\
\
 \
\
  if (isResend && resendBtn.disabled) return;\
\
 \
\
  el("sendBtn").disabled = true;\
\
 \
\
  if (isResend) \{\
\
    resendBtn.disabled = true;\
\
  \}\
\
 \
\
  try \{\
\
    await api("/api/auth/request-otp", \{\
\
      method: "POST",\
\
      body: JSON.stringify(\{ email \})\
\
    \});\
\
 \
\
    el("emailStep").classList.add("hidden");\
\
    el("otpStep").classList.remove("hidden");\
\
 \
\
    startResendCountdown(30);\
\
 \
\
    msg("Your login OTP has been sent. Please check your email.", false);\
\
 \
\
  \} catch (e) \{\
\
    msg(e.message);\
\
 \
\
    if (isResend) \{\
\
      resendBtn.disabled = false;\
\
    \}\
\
 \
\
  \} finally \{\
\
    el("sendBtn").disabled = false;\
\
  \}\
\
\}\
\
 \
\
  function backToEmail() \{\
\
  if (resendTimerInterval) \{\
\
    clearInterval(resendTimerInterval);\
\
    resendTimerInterval = null;\
\
  \}\
\
 \
\
  el("emailStep").classList.remove("hidden");\
\
  el("otpStep").classList.add("hidden");\
\
 \
\
  el("otp").value = "";\
\
  el("resendBtn").disabled = true;\
\
  el("resendBtn").textContent = "Resend OTP (30s)";\
\
  el("resendTimer").textContent =\
\
    "You can request another OTP in 30 seconds.";\
\
 \
\
  msg("");\
\
\}\
\
 \
\
async function verifyOTP() \{\
\
  try \{\
\
    const result = await api("/api/auth/verify-otp", \{\
\
      method: "POST",\
\
      body: JSON.stringify(\{\
\
  name: el("fullName").value.trim(),\
\
  email: el("email").value.trim().toLowerCase(),\
\
  code: el("otp").value.trim()\
\
\})\
\
    \});\
\
    currentUser = result.user;\
\
    await loadApp();\
\
  \} catch (e) \{ msg(e.message); \}\
\
\}\
\
["fullName", "email"].forEach(function(id) \{\
  el(id).addEventListener("keydown", function(event) \{\
    if (event.key === "Enter") \{\
      event.preventDefault();\
\
      if (!el("sendBtn").disabled) \{\
        sendOTP();\
      \}\
    \}\
  \});\
\});\
\
let otpEnterInProgress = false;\
\
el("otp").addEventListener("keydown", function(event) \{\
  if (event.key === "Enter") \{\
    event.preventDefault();\
\
    if (otpEnterInProgress) return;\
\
    otpEnterInProgress = true;\
\
    verifyOTP().finally(function() \{\
      otpEnterInProgress = false;\
    \});\
  \}\
\});\
\
// Enter key support for login\
["fullName", "email"].forEach(function(id) \{\
  el(id).addEventListener("keydown", function(event) \{\
    if (event.key === "Enter") \{\
      event.preventDefault();\
      if (!el("sendBtn").disabled) \{\
        sendOTP();\
      \}\
    \}\
  \});\
\});\
\
// Enter key support for OTP verification\
el("otp").addEventListener("keydown", function(event) \{\
  if (event.key === "Enter") \{\
    event.preventDefault();\
    verifyOTP();\
  \}\
\});\
\
async function logout() \{\
\
  try \{\
\
    await api("/api/auth/logout", \{\
\
      method: "POST",\
\
      body: "\{\}"\
\
    \});\
\
  \} finally \{\
\
    currentUser = null;\
\
 \
\
    el("profileMenu").classList.add("hidden");\
\
 \
\
    el("appPanel").classList.add("hidden");\
\
    el("profileWrap").classList.add("hidden");\
\
    el("loginPanel").classList.remove("hidden");\
\
 \
\
    el("fullName").value = "";\
\
    el("email").value = "";\
\
    el("otp").value = "";\
\
 \
\
    backToEmail();\
\
  \}\
\
\}\
\
 \
\
function renderProfile() \{\
\
  const name = currentUser?.name || "User";\
\
  const email = currentUser?.email || "";\
\
  const role = currentUser?.role === "admin" ? "Admin" : "Partner";\
\
  const initial = name.trim().charAt(0).toUpperCase() || "U";\
\
 \
\
  el("profileAvatar").textContent = initial;\
\
  el("profileAvatarLarge").textContent = initial;\
\
  el("profileName").textContent = name;\
\
  el("profileRole").textContent = role;\
\
  el("profileMenuName").textContent = name;\
\
  el("profileEmail").textContent = email;\
\
  el("profileMenuRole").textContent = role;\
\
\}\
\
 \
\
function toggleProfile() \{\
\
  el("profileMenu").classList.toggle("hidden");\
\
\}\
\
  \
\
async function refreshDashboardSnapshot() \{\
  const data = await api("/api/dashboard");\
  dashboardData = data;\
  el("totalItems").textContent = data.summary?.total_items || 0;\
  el("lowStock").textContent = data.summary?.low_stock || 0;\
  renderItems(data.items || []);\
  renderTransactions(data.transactions || []);\
\}\
\
async function loadApp() \{\
\
  const data = await api("/api/dashboard");\
\
  dashboardData = data;\
\
  currentUser = data.user;\
\
  el("loginPanel").classList.add("hidden");\
\
  el("appPanel").classList.remove("hidden");\
\
  el("profileWrap").classList.remove("hidden");\
\
  renderProfile();\
\
  const admin = currentUser.role === "admin";\
\
  el("placeOrderNav").classList.toggle("hidden", !admin);\
  el("purchaseOrdersNav").classList.toggle("hidden", !admin);\
  el("aiPurchasingNav").classList.toggle("hidden", !admin);\
  el("rateComparisonNav").classList.toggle("hidden", !admin);\
  el("rateExportOption").classList.toggle("hidden", !admin);\
\
  el("adminArea").classList.toggle("hidden", !admin);\
\
  el("rateAdminForms").classList.toggle("hidden", !admin);\
\
  el("roleLabel").textContent = admin ? "Admin" : "Partner";\
\
  el("totalItems").textContent = data.summary?.total_items || 0;\
\
  el("lowStock").textContent = data.summary?.low_stock || 0;\
\
  renderItems(data.items || []);\
\
  renderTransactions(data.transactions || []);\
\
  // Load only the dashboard on startup. Other pages fetch their own data\
  // when opened, keeping refresh and first paint responsive.\
  if (admin) \{\
    loadUsers().catch(function(error) \{\
      console.error("User list could not be loaded:", error);\
    \});\
  \}\
\
  if (admin) \{\
    const orderItemsContainer = el("orderItems");\
    if (orderItemsContainer && !orderItemsContainer.children.length) addOrderRow();\
    const orderDateInput = el("orderDate");\
    if (orderDateInput) orderDateInput.value = new Date().toISOString().slice(0, 10);\
    const receivedDateInput = el("receivedDate");\
    if (receivedDateInput) receivedDateInput.value = new Date().toISOString().slice(0, 10);\
  \}\
\
  const transactionDateInput = el("transactionDate");\
  if (transactionDateInput) transactionDateInput.value = new Date().toISOString().slice(0, 10);\
\
  showTab("dashboard");\
\
\}\
\
 \
\
function renderItems(items) \{\
\
  el("itemsBody").innerHTML = items.map(item => \{\
\
    const low = Number(item.current_stock) <= Number(item.minimum_stock);\
\
    const edit = currentUser.role === "admin"\
\
      ? '<button class="secondary no-print" onclick="editItemPrompt(' +\
\
        escapeText(JSON.stringify(item.id)) + ')">Edit</button>' : "";\
\
    return '<tr><td>' + escapeText(item.name) + '</td><td>' +\
\
      escapeText(item.category) + '</td><td>' + escapeText(item.unit) +\
\
      '</td><td>' + item.opening_stock + '</td><td>' + item.current_stock +\
\
      '</td><td>' + item.minimum_stock + '</td><td class="' +\
\
      (low ? 'low' : '') + '">' + (low ? 'Low stock' : 'Available') +\
\
      '</td><td class="adminColumn">' + edit + '</td></tr>';\
\
  \}).join("");\
\
 \
\
  el("transactionItem").innerHTML = items.map(item =>\
\
    '<option value="' + escapeText(item.id) + '">' +\
\
    escapeText(item.name) + '</option>'\
\
  ).join("");\
\
\}\
\
 \
\
let transactionRowsCache = [];\
\
function renderTransactions(rows) \{\
  transactionRowsCache = Array.isArray(rows) ? rows.slice() : [];\
  filterTransactions();\
\}\
\
\
function formatTransactionDate(dateValue) \{\
  const parts = String(dateValue || "").slice(0, 10).split("-");\
  if (parts.length !== 3) return "";\
  return parts[2] + "/" + parts[1] + "/" + parts[0];\
\}\
\
function formatTransactionTime(createdAtValue) \{\
  if (!createdAtValue) return "--:--";\
\
  const raw = String(createdAtValue).trim();\
  const iso = raw.includes("T") ? raw : raw.replace(" ", "T") + "Z";\
  const parsed = new Date(iso);\
\
  if (Number.isNaN(parsed.getTime())) return "--:--";\
\
  return new Intl.DateTimeFormat("en-GB", \{\
    timeZone: "Asia/Kolkata",\
    hour: "2-digit",\
    minute: "2-digit",\
    hourCycle: "h23"\
  \}).format(parsed);\
\}\
\
function filterTransactions() \{\
  const body = el("transactionsBody");\
  if (!body) return;\
\
  const searchInput = el("transactionItemSearch");\
  const query = String(searchInput ? searchInput.value : "")\
    .trim().toLocaleLowerCase();\
\
  const filtered = query\
    ? transactionRowsCache.filter(function(t) \{\
        return String(t.item_name || "")\
          .toLocaleLowerCase().includes(query);\
      \})\
    : transactionRowsCache;\
\
  body.innerHTML = filtered.map(function(t) \{\
    const date = formatTransactionDate(t.transaction_date);\
    const time = formatTransactionTime(t.created_at);\
\
    return '<tr><td>' + escapeText(date) +\
      '</td><td>' + escapeText(time) +\
      '</td><td>' + escapeText(t.item_name || "") +\
      '</td><td>' + escapeText(t.transaction_type || "") +\
      '</td><td>' + escapeText(t.unit || "Piece") +\
      '</td><td>' + escapeText(t.quantity) +\
      '</td><td>' + escapeText(t.balance_after) +\
      '</td><td>' + escapeText(t.notes || "") + '</td></tr>';\
  \}).join("") || '<tr><td colspan="8">No matching transactions found.</td></tr>';\
\
  const summary = el("transactionsSearchSummary");\
  if (summary) \{\
    summary.textContent = query\
      ? "Showing " + filtered.length +\
        " matching transactions out of " +\
        transactionRowsCache.length + " total records."\
      : "Showing all " + transactionRowsCache.length + " transactions.";\
  \}\
\}\
\
function escapeText(value) \{\
\
  return String(value ?? "").replace(/[&<>"']/g, c => (\{\
\
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"\
\
  \})[c]);\
\
\}\
\
 \
\
async function addItem() \{\
\
  try \{\
\
    await api("/api/items", \{\
\
      method: "POST",\
\
      body: JSON.stringify(\{\
\
        name: el("itemName").value,\
\
        category: el("itemCategory").value,\
\
        unit: el("itemUnit").value,\
\
        opening_stock: el("openingStock").value,\
\
        minimum_stock: el("minimumStock").value\
\
      \})\
\
    \});\
\
    alert("Item add ho gaya.");\
\
    ["itemName","itemCategory","itemUnit"].forEach(id => el(id).value = "");\
\
    await loadApp();\
\
  \} catch (e) \{ alert(e.message); \}\
\
\}\
\
 \
\
async function editItemPrompt(id) \{\
\
  const item = dashboardData.items.find(x => x.id === id);\
\
  if (!item) return;\
\
  const name = prompt("Item name:", item.name);\
\
  if (name === null) return;\
\
  const category = prompt("Category:", item.category || "");\
\
  if (category === null) return;\
\
  const unit = prompt("Unit:", item.unit);\
\
  if (unit === null) return;\
\
  const minimum = prompt("Minimum stock:", item.minimum_stock);\
\
  if (minimum === null) return;\
\
 \
\
  try \{\
\
    await api("/api/items/" + encodeURIComponent(id), \{\
\
      method: "PATCH",\
\
      body: JSON.stringify(\{ name, category, unit, minimum_stock: minimum \})\
\
    \});\
\
    await loadApp();\
\
    alert("Item updated successfully.");\
\
  \} catch (e) \{ alert(e.message); \}\
\
\}\
\
 \
\
async function saveTransaction() \{\
\
  try \{\
\
    await api("/api/transactions", \{\
\
      method: "POST",\
\
      body: JSON.stringify(\{\
\
        item_id: el("transactionItem").value,\
\
        transaction_type: el("transactionType").value,\
\
        quantity: el("transactionQty").value,\
\
        transaction_date: el("transactionDate").value,\
\
        notes: el("transactionNotes").value\
\
      \})\
\
    \});\
\
    alert("Stock record save ho gaya.");\
\
    el("transactionQty").value = "";\
\
    el("transactionNotes").value = "";\
\
    await loadApp();\
\
  \} catch (e) \{ alert(e.message); \}\
\
\}\
\
 \
\
async function loadUsers() \{\
\
  try \{\
\
    const data = await api("/api/admin/users");\
\
    el("usersBody").innerHTML = data.users.map(user => \{\
\
      const action = user.role === "admin" ? "Admin" :\
\
        '<button class="secondary no-print" onclick="toggleUser(' +\
\
        escapeText(JSON.stringify(user.id)) + ',' + escapeText(JSON.stringify(user.status)) + ')">' +\
\
        (user.status === "blocked" ? "Unblock" : "Block") + '</button>';\
\
      return '<tr><td>' + escapeText(user.name) + '</td><td>' +\
\
        escapeText(user.email) + '</td><td>' +\
\
        escapeText(user.created_at) + '</td><td>' +\
\
        escapeText(user.status) + '</td><td>' + action + '</td></tr>';\
\
    \}).join("");\
\
  \} catch (e) \{ console.error(e); \}\
\
\}\
\
 \
\
async function toggleUser(id, status) \{\
\
  const next = status === "blocked" ? "active" : "blocked";\
\
  if (!confirm("Is user ka status " + next + " karna hai?")) return;\
\
  try \{\
\
    await api("/api/admin/users/" + encodeURIComponent(id), \{\
\
      method: "PATCH", body: JSON.stringify(\{ status: next \})\
\
    \});\
\
    await loadUsers();\
\
  \} catch (e) \{ alert(e.message); \}\
\
\}\
\
// Fixed user-approved order message template. The AI phase will replace ONLY these placeholders.\
const ORDER_MESSAGE_TEMPLATE = [\
  "\uc0\u2358 \u2381 \u2352 \u2368  \{\{VENDOR_NAME\}\}",\
  "\uc0\u2332 \u2351  \u2350 \u2366 \u2340 \u2366  \u2325 \u2368   \u55357 \u56911 \u55357 \u56911 \u55357 \u56842 ",\
  "",\
  "\uc0\u2361 \u2350 \u2375 \u2306  \u2349 \u2306 \u2337 \u2366 \u2352 \u2375  \u2350 \u2375 \u2306  \u2344 \u2367 \u2350 \u2381 \u2344 \u2354 \u2367 \u2326 \u2367 \u2340  \u2357 \u2360 \u2381 \u2340 \u2369 \u2323 \u2306  \u2325 \u2368  \u2310 \u2357 \u2358 \u2381 \u2351 \u2325 \u2340 \u2366  \u2361 \u2376 :-",\
  "\{\{ITEM_LINES\}\}",\
  "\uc0\u2310 \u2357 \u2358 \u2381 \u2351 \u2325  \u2337 \u2367 \u2354 \u2368 \u2357 \u2352 \u2368  \u2342 \u2367 \u2344 \u2366 \u2306 \u2325 : \{\{DELIVERY_DATE\}\}",\
  "\uc0\u2310 \u2357 \u2358 \u2381 \u2351 \u2325  \u2337 \u2367 \u2354 \u2368 \u2357 \u2352 \u2368  \u2360 \u2350 \u2351 : \{\{DELIVERY_TIME\}\}",\
  "\uc0\u2351 \u2342 \u2367  \u2310 \u2357 \u2358 \u2381 \u2351 \u2325  \u2361 \u2379  \u2340 \u2379  \u2348 \u2367 \u2354  (\u2346 \u2370 \u2352 \u2381 \u2339  \u2351 \u2366  \u2310 \u2306 \u2358 \u2367 \u2325 )\u2311 \u2360  \u2344 \u2366 \u2350  \u2319 \u2357 \u2306  \u2346 \u2340 \u2375  \u2346 \u2352  \u2348 \u2344 \u2366 \u2319 \u2306 :-",\
  "Badri Bhagat Jhandewala Temple Society 10196, jhandewala pahadganj New Delhi- 110055",\
  "",\
  "Kindly send the RTGS details for payment along with the bill.",\
  "",\
  "\uc0\u2346 \u2361 \u2369 \u2306 \u2330  \u2325 \u2375  \u2360 \u2350 \u2351  \u2360 \u2306 \u2346 \u2352 \u2381 \u2325  \u2357 \u2381 \u2351 \u2325 \u2381 \u2340 \u2367 ",\
  "\uc0\u2358 \u2381 \u2352 \u2368  \u2357 \u2367 \u2349 \u2369 \u2352 \u2306 \u2332 \u2344   \u2342 \u2366 \u2360  \u2332 \u2368 -   9891510724, \u2319 \u2357 \u2306 ",\
  "\uc0\u2358 \u2381 \u2352 \u2368  \u2350 \u2344 \u2379 \u2332  \u2325 \u2369 \u2350 \u2366 \u2352  \u2327 \u2369 \u2346 \u2381 \u2340 \u2366  \u2332 \u2368  -  9540393848",\
  "",\
  "\uc0\u2325 \u2369 \u2354 \u2349 \u2370 \u2359 \u2339  \u2310 \u2361 \u2370 \u2332 \u2366  ",\
  "\uc0\u2360 \u2330 \u2367 \u2357 ",\
  "\uc0\u2333 \u2306 \u2337 \u2375 \u2357 \u2366 \u2354 \u2366  \u2342 \u2375 \u2357 \u2368  \u2350 \u2306 \u2342 \u2367 \u2352 ."\
].join("\\n");\
\
let orderVendors = [];\
\
let editingVendorId = null;\
\
 \
\
async function loadVendors() \{\
\
  const data = await api("/api/admin/vendors");\
\
  orderVendors = data.vendors || [];\
\
 \
\
  const orderVendorSelect = el("orderVendor");\
  if (orderVendorSelect) \{\
    orderVendorSelect.innerHTML =\
      '<option value="">Select vendor</option>' +\
      orderVendors.map(function(v) \{\
        return '<option value="' + escapeText(v.id) + '">' +\
          escapeText(v.name) + '</option>';\
      \}).join("");\
  \}\
\
 \
\
  el("vendorsBody").innerHTML = orderVendors.map(function(v) \{\
\
    return '<tr><td>' + escapeText(v.name) + '</td>' +\
\
      '<td>' + escapeText(v.phone) + '</td><td>' +\
\
      '<button type="button" class="secondary" ' +\
\
      'data-vendor-id="' + v.id + '" ' +\
\
      'onclick="editVendorPrompt(this.dataset.vendorId)">Edit</button> ' +\
\
      '<button type="button" class="danger" ' +\
\
      'data-vendor-id="' + v.id + '" ' +\
\
      'onclick="removeVendor(this.dataset.vendorId)">Delete</button>' +\
\
      '</td></tr>';\
\
  \}).join("");\
\
 \
\
  updateVendorPhone();\
\
\}\
\
 \
\
let purchaseOrdersCache = [];\
\
let selectedPurchaseOrderData = null;\
let lastSavedPOId = null;\
let lastSavedPONumber = "";\
let lastSavedVendorId = "";\
let lastSavedOrderMessage = "";\
\
 \
\
function addOrderRow() \{\
\
  markOrderDirty();\
  const row = document.createElement("tr");\
\
  row.className = "orderItemRow";\
\
  row.innerHTML =\
\
    '<td class="orderSr"></td>' +\
\
    '<td><input class="orderItemName po-input po-name-input" placeholder="Item name" oninput="updateOrderTotals()" onblur="suggestOrderRate(this)"></td>' +\
\
    '<td><input class="orderItemQty po-input" type="number" min="0.001" step="0.001" placeholder="Qty" oninput="updateOrderTotals()"></td>' +\
\
    '<td><input class="orderItemUnit po-input" value="Kg" placeholder="Unit" oninput="this.dataset.userEdited=1;markOrderDirty()"></td>' +\
\
    '<td><input class="orderItemRate po-input" type="number" min="0" step="0.01" placeholder="Price" oninput="this.dataset.autoRate=0;updateOrderTotals()"></td>' +\
\
    '<td class="orderItemTotal">\uc0\u8377 0.00</td>' +\
\
    '<td class="no-print"><button class="danger" type="button" onclick="this.closest(\\'.orderItemRow\\').remove();renumberOrderRows();updateOrderTotals()">Remove</button></td>';\
\
  el("orderItems").appendChild(row);\
\
  renumberOrderRows();\
\
\}\
\
 \
\
function renumberOrderRows() \{\
\
  Array.from(document.querySelectorAll(".orderItemRow")).forEach(function(row, index) \{\
\
    row.querySelector(".orderSr").textContent = index + 1;\
\
  \});\
\
\}\
\
 \
\
function updateVendorPhone() \{\
  const select = el("orderVendor");\
  const phone = el("vendorPhone");\
  if (!select || !phone) return;\
  const vendor = orderVendors.find(function(v) \{ return v.id === select.value; \});\
  phone.textContent = vendor ? "WhatsApp: " + vendor.phone : "";\
\}\
\
 \
\
function suggestOrderRate(nameInput) \{\
\
  const row = nameInput.closest(".orderItemRow");\
\
  if (!row || !el("orderVendor").value) return;\
\
  const name = nameInput.value.trim().toLowerCase();\
\
  const product = (rateComparisonData.products || []).find(function(p) \{ return p.name.trim().toLowerCase() === name; \});\
\
  if (!product) return;\
\
  const latest = latestRateMap().get(product.id + "|" + el("orderVendor").value);\
\
  const rateInput = row.querySelector(".orderItemRate");\
\
  const unitInput = row.querySelector(".orderItemUnit");\
\
  if (latest && rateInput && (rateInput.value === "" || rateInput.dataset.autoRate === "1")) \{\
\
    rateInput.value = latest.rate;\
\
    rateInput.dataset.autoRate = "1";\
\
  \}\
\
  if (product.unit && unitInput && (!unitInput.dataset.userEdited || unitInput.dataset.userEdited !== "1")) \{\
\
    unitInput.value = product.unit;\
\
  \}\
\
\}\
\
 \
\
function collectOrderItems() \{\
\
  return Array.from(document.querySelectorAll(".orderItemRow")).map(function(row) \{\
\
    return \{\
\
      name: row.querySelector(".orderItemName").value.trim(),\
\
      quantity: Number(row.querySelector(".orderItemQty").value),\
\
      unit: row.querySelector(".orderItemUnit").value.trim() || "Piece",\
\
      rate: Number(row.querySelector(".orderItemRate").value)\
\
    \};\
\
  \}).filter(function(item) \{ return item.name || item.quantity || item.rate; \});\
\
\}\
\
 \
\
function markOrderDirty() \{\
  if (!lastSavedPOId) return;\
  lastSavedPOId = null;\
  lastSavedPONumber = "";\
  lastSavedVendorId = "";\
  lastSavedOrderMessage = "";\
  el("saveOrderBtn").classList.remove("hidden");\
  el("saveOrderBtn").disabled = false;\
  el("saveOrderBtn").textContent = "Save PO";\
  el("nextToReceiveBtn").classList.add("hidden");\
  el("openSavedPOWhatsAppBtn").classList.add("hidden");\
\}\
\
function updateOrderTotals() \{\
\
  markOrderDirty();\
  let subtotal = 0;\
\
  document.querySelectorAll(".orderItemRow").forEach(function(row) \{\
\
    const qty = Number(row.querySelector(".orderItemQty").value || 0);\
\
    const rate = Number(row.querySelector(".orderItemRate").value || 0);\
\
    const amount = qty * rate;\
\
    subtotal += amount;\
\
    row.querySelector(".orderItemTotal").textContent = money(amount);\
\
  \});\
\
  const tax = Number(el("orderTax").value || 0);\
\
  el("orderGrandTotal").value = (subtotal + tax).toFixed(2);\
\
\}\
\
 \
\
function buildOrderMessage(poNumber) \{\
\
  const vendor = orderVendors.find(function(v) \{ return v.id === el("orderVendor").value; \});\
\
  if (!vendor) throw new Error("Please select a vendor.");\
\
  const items = collectOrderItems().filter(function(item) \{ return item.name && item.quantity > 0; \});\
\
  if (!items.length) throw new Error("Please add at least one item with quantity.");\
\
  const itemLines = items.map(function(item, index) \{\
\
    return (index + 1) + ". " + item.name + " - " + item.quantity + " " + item.unit;\
\
  \}).join("\\n");\
\
  return "\uc0\u2358 \u2381 \u2352 \u2368  " + vendor.name +\
\
    "\\nPurchase Order: " + (poNumber || "Will be generated after saving") +\
\
    "\\n\uc0\u2332 \u2351  \u2350 \u2366 \u2340 \u2366  \u2325 \u2368   \u55357 \u56911 \u55357 \u56911 \u55357 \u56842 " +\
\
    "\\n\\n\uc0\u2361 \u2350 \u2375 \u2306  \u2349 \u2306 \u2337 \u2366 \u2352 \u2375  \u2350 \u2375 \u2306  \u2344 \u2367 \u2350 \u2381 \u2344 \u2354 \u2367 \u2326 \u2367 \u2340  \u2357 \u2360 \u2381 \u2340 \u2369 \u2323 \u2306  \u2325 \u2368  \u2310 \u2357 \u2358 \u2381 \u2351 \u2325 \u2340 \u2366  \u2361 \u2376 :-\\n" + itemLines +\
\
    "\\n\uc0\u2351 \u2342 \u2367  \u2310 \u2357 \u2358 \u2381 \u2351 \u2325  \u2361 \u2379  \u2340 \u2379  \u2348 \u2367 \u2354  (\u2346 \u2370 \u2352 \u2381 \u2339  \u2351 \u2366  \u2310 \u2306 \u2358 \u2367 \u2325 )\u2311 \u2360  \u2344 \u2366 \u2350  \u2319 \u2357 \u2306  \u2346 \u2340 \u2375  \u2346 \u2352  \u2348 \u2344 \u2366 \u2319 \u2306 :-" +\
\
    "\\nBadri Bhagat Jhandewala Temple Society 10196, jhandewala pahadganj New Delhi- 110055" +\
\
    "\\n\\nKindly send the RTGS details for payment along with the bill." +\
\
    "\\n\\n\uc0\u2346 \u2361 \u2369 \u2306 \u2330  \u2325 \u2375  \u2360 \u2350 \u2351  \u2360 \u2306 \u2346 \u2352 \u2381 \u2325  \u2357 \u2381 \u2351 \u2325 \u2381 \u2340 \u2367 " +\
\
    "\\n\uc0\u2358 \u2381 \u2352 \u2368  \u2357 \u2367 \u2349 \u2369 \u2352 \u2306 \u2332 \u2344   \u2342 \u2366 \u2360  \u2332 \u2368 -   9891510724, \u2319 \u2357 \u2306 " +\
\
    "\\n\uc0\u2358 \u2381 \u2352 \u2368  \u2350 \u2344 \u2379 \u2332  \u2325 \u2369 \u2350 \u2366 \u2352  \u2327 \u2369 \u2346 \u2381 \u2340 \u2366  \u2332 \u2368  -  9540393848" +\
\
    "\\n\\n\uc0\u2325 \u2369 \u2354 \u2349 \u2370 \u2359 \u2339  \u2310 \u2361 \u2370 \u2332 \u2366  " +\
\
    "\\n\uc0\u2360 \u2330 \u2367 \u2357 " +\
\
    "\\n\uc0\u2333 \u2306 \u2337 \u2375 \u2357 \u2366 \u2354 \u2366  \u2342 \u2375 \u2357 \u2368  \u2350 \u2306 \u2342 \u2367 \u2352 .";\
\
\}\
\
 \
\
function previewOrder() \{\
\
  try \{ el("orderPreview").value = buildOrderMessage(); \}\
\
  catch (error) \{ alert(error.message); \}\
\
\}\
\
 \
\
async function copyOrderMessage() \{\
\
  try \{\
\
    await navigator.clipboard.writeText(el("orderPreview").value || buildOrderMessage());\
\
    alert("Order message copied.");\
\
  \} catch (error) \{ alert(error.message); \}\
\
\}\
\
 \
\
async function saveOrderAndOpenWhatsApp() \{\
  const button = el("saveOrderBtn");\
  button.disabled = true;\
  button.textContent = "Saving Purchase Order...";\
\
  try \{\
    const vendorId = el("orderVendor").value;\
    const vendor = orderVendors.find(function(v) \{ return v.id === vendorId; \});\
    if (!vendor) throw new Error("Please select a vendor.");\
\
    const items = collectOrderItems();\
    const orderRows = Array.from(document.querySelectorAll(".orderItemRow"));\
\
    if (!items.length ||\
        items.some(function(x) \{\
          return !x.name || !Number.isFinite(x.quantity) || x.quantity <= 0 ||\
            !Number.isFinite(x.rate) || x.rate < 0;\
        \}) ||\
        orderRows.some(function(row) \{\
          return row.querySelector(".orderItemName").value.trim() &&\
            row.querySelector(".orderItemRate").value.trim() === "";\
        \})) \{\
      throw new Error("Complete every item name, quantity and price before saving.");\
    \}\
\
    const saved = await api("/api/admin/purchase-orders", \{\
      method: "POST",\
      body: JSON.stringify(\{\
        vendor_id: vendorId,\
        order_date: el("orderDate").value,\
        tax_amount: el("orderTax").value || 0,\
        items: items\
      \})\
    \});\
\
    lastSavedPOId = saved.id;\
    lastSavedPONumber = saved.po_number;\
    lastSavedVendorId = vendorId;\
    lastSavedOrderMessage = buildOrderMessage(saved.po_number);\
    el("orderPreview").value = lastSavedOrderMessage;\
\
    await loadPurchaseOrderHistory();\
\
    const unmapped = (saved.items || [])\
      .filter(function(item) \{ return !item.inventory_item_id; \})\
      .map(function(item) \{ return item.name; \});\
\
    button.classList.add("hidden");\
    el("nextToReceiveBtn").classList.remove("hidden");\
    el("openSavedPOWhatsAppBtn").classList.remove("hidden");\
\
    alert("Purchase Order " + saved.po_number + " saved successfully." +\
      (unmapped.length\
        ? "\\\\n\\\\nThese items are not linked to active Inventory Items, so their receipt will not update stock automatically: " + unmapped.join(", ")\
        : "\\\\nAll ordered items are linked to Inventory Items for automatic stock updates.") +\
      "\\\\n\\\\nClick Next to enter received quantities and prices.");\
\
  \} catch (error) \{\
    alert(error.message || "Unable to save Purchase Order.");\
  \} finally \{\
    if (!lastSavedPOId) \{\
      button.disabled = false;\
      button.textContent = "Save PO";\
    \}\
  \}\
\}\
\
async function goToOrderReceived() \{\
  if (!lastSavedPOId) \{\
    alert("Please save the Purchase Order first.");\
    return;\
  \}\
  const savedId = lastSavedPOId;\
  showTab("purchaseOrders", \{ skipPurchaseOrderRefresh: true \});\
  await loadPurchaseOrderHistory();\
  await showOrderSubTab("receive", savedId);\
  el("receivePOContent").scrollIntoView(\{ behavior: "smooth", block: "start" \});\
\}\
\
function openSavedPOWhatsApp() \{\
  if (!lastSavedPOId || !lastSavedOrderMessage) \{\
    alert("Please save the Purchase Order first.");\
    return;\
  \}\
  const vendor = orderVendors.find(function(v) \{ return v.id === lastSavedVendorId; \});\
  if (!vendor) \{\
    alert("Saved vendor details could not be found. Open the saved PO from Purchase Order History.");\
    return;\
  \}\
  const url = "https://wa.me/91" + vendor.phone + "?text=" +\
    encodeURIComponent(lastSavedOrderMessage);\
  window.open(url, "_blank", "noopener");\
\}\
\
async function showOrderSubTab(name, selectId) \{\
  const validTabs = ["history", "receive"];\
  if (!validTabs.includes(name)) return;\
\
  const historySection = el("poHistoryTab");\
  const receiveSection = el("poReceiveTab");\
  if (historySection) historySection.classList.toggle("hidden", name !== "history");\
  if (receiveSection) receiveSection.classList.toggle("hidden", name !== "receive");\
\
  document.querySelectorAll("[data-order-subtab]").forEach(function(button) \{\
    button.classList.toggle("active", button.dataset.orderSubtab === name);\
  \});\
\
  if (name === "history") \{\
    await loadPurchaseOrderHistory();\
  \} else \{\
    if (!purchaseOrdersCache.length) await loadPurchaseOrderHistory();\
    await loadSelectedPOOptions(selectId);\
  \}\
\}\
\
 \
async function refreshPurchaseOrderHistory(button) \{\
  if (button && button.disabled) return;\
  const oldText = button ? button.textContent : "Refresh";\
  if (button) \{ button.disabled = true; button.textContent = "Refreshing..."; \}\
  try \{\
    await loadPurchaseOrderHistory();\
    if (button) button.textContent = "Updated";\
  \} catch (error) \{\
    console.error("Purchase Order History refresh failed:", error);\
    alert(error.message || "Could not refresh Purchase Order History.");\
  \} finally \{\
    if (button) \{\
      button.disabled = false;\
      window.setTimeout(function() \{ button.textContent = oldText; \}, 900);\
    \}\
  \}\
\}\
\
async function loadPurchaseOrderHistory() \{\
  const purchaseOrdersBody = el("purchaseOrdersBody");\
  if (!purchaseOrdersBody) throw new Error("Purchase Order History table is not available. Open the Purchase Order History tab and try again.");\
  purchaseOrdersBody.innerHTML = '<tr><td colspan="7">Loading purchase orders...</td></tr>';\
  try \{\
    const data = await api("/api/admin/purchase-orders", \{ cache: "no-store" \});\
    purchaseOrdersCache = Array.isArray(data.orders) ? data.orders : [];\
    purchaseOrdersBody.innerHTML = purchaseOrdersCache.map(function(po) \{\
      return '<tr><td>' + escapeText(po.po_number || "") + '</td><td>' + escapeText(po.order_date || "") +\
        '</td><td>' + escapeText(po.vendor_name || "") + '</td><td>' + Number(po.item_count || 0) +\
        '</td><td>' + money(po.total_amount || 0) + '</td><td class="po-status">' + escapeText(String(po.status || "").replace(/_/g, " ")) +\
        '</td><td><button type="button" class="secondary" data-po-action="open" data-po-id="' + escapeText(String(po.id || "")) + '" onclick="openPOForReceiving(this.dataset.poId)">Open</button></td></tr>';\
    \}).join("") || '<tr><td colspan="7">No Purchase Orders saved yet.</td></tr>';\
    renderPurchaseOrderSelectOptions();\
    return purchaseOrdersCache;\
  \} catch (error) \{\
    purchaseOrdersCache = [];\
    purchaseOrdersBody.innerHTML = '<tr><td colspan="7">' + escapeText(error.message || "Could not load Purchase Order History.") + '</td></tr>';\
    throw error;\
  \}\
\}\
\
 \
\
function renderPurchaseOrderSelectOptions(selectId) \{\
  const select = el("receivePOSelect");\
  if (!select) return;\
  const current = selectId || select.value;\
  select.innerHTML = '<option value="">Select saved PO</option>' + purchaseOrdersCache.map(function(po) \{\
    return '<option value="' + escapeText(po.id) + '">' + escapeText(po.po_number + " \'b7 " + po.vendor_name + " \'b7 " + po.status.replace(/_/g, " ")) + '</option>';\
  \}).join("");\
  if (current && purchaseOrdersCache.some(function(po) \{ return po.id === current; \})) select.value = current;\
\}\
\
async function loadSelectedPOOptions(selectId) \{\
  renderPurchaseOrderSelectOptions(selectId);\
  const select = el("receivePOSelect");\
  if (select && select.value) await loadSelectedPurchaseOrder();\
  else \{\
    selectedPurchaseOrderData = null;\
    el("receivePOContent").classList.add("hidden");\
    el("receivePOInfo").textContent = "";\
    el("poVariationReport").classList.add("hidden");\
    el("poVariationReport").innerHTML = "";\
  \}\
\}\
\
async function openPOForReceiving(id) \{\
  const poId = String(id || "");\
  if (!poId) \{ alert("This Purchase Order is missing its ID. Refresh the history and try again."); return; \}\
  try \{\
    if (!currentUser || currentUser.role !== "admin") throw new Error("Only an admin can open Purchase Orders.");\
    showTab("purchaseOrders", \{ skipPurchaseOrderRefresh: true \});\
    await loadPurchaseOrderHistory();\
    if (!purchaseOrdersCache.some(function(po) \{ return String(po.id) === poId; \})) \{\
      throw new Error("This Purchase Order was not found in the latest history. Refresh and try again.");\
    \}\
    await showOrderSubTab("receive", poId);\
    const select = el("receivePOSelect");\
    if (!select || String(select.value) !== poId) throw new Error("Could not select this Purchase Order. Open Order Received and select it manually.");\
    const receivePanel = el("poReceiveTab");\
    if (receivePanel) receivePanel.scrollIntoView(\{ behavior: "smooth", block: "start" \});\
  \} catch (error) \{\
    console.error("Open Purchase Order failed:", error);\
    alert(error.message || "Could not open this Purchase Order.");\
  \}\
\}\
\
 \
\
async function loadSelectedPurchaseOrder() \{\
\
  const id = el("receivePOSelect").value;\
\
  selectedPurchaseOrderData = null;\
\
  el("receivePOContent").classList.add("hidden");\
\
  if (!id) \{\
    el("receivePOInfo").textContent = "";\
    el("poVariationReport").classList.add("hidden");\
    el("poVariationReport").innerHTML = "";\
    return;\
  \}\
\
  try \{\
\
    const data = await api("/api/admin/purchase-orders/" + encodeURIComponent(id));\
\
    selectedPurchaseOrderData = data;\
\
    const po = data.order;\
\
    el("receivePOInfo").textContent = po.po_number + " \'b7 " + po.vendor_name + " \'b7 Ordered: " + po.order_date + " \'b7 Status: " + po.status.replace(/_/g, " ");\
\
    el("receivedDate").value = new Date().toISOString().slice(0, 10);\
\
    el("orderedInfoBody").innerHTML = data.items.map(function(item, index) \{\
\
      return '<tr><td>' + (index + 1) + '</td><td>' + escapeText(item.item_name) + '</td><td>' + item.quantity + ' ' + escapeText(item.unit) +\
\
        '</td><td>' + (item.rate_pending ? 'Pending rate' : money(item.rate)) + '</td><td>' + (item.rate_pending ? 'Pending rate' : money(item.amount)) + '</td></tr>';\
\
    \}).join("") + '<tr><td colspan="4"><b>Tax</b></td><td><b>' + money(po.tax_amount) + '</b></td></tr><tr><td colspan="4"><b>Grand Total</b></td><td><b>' + money(po.total_amount) + '</b></td></tr>';\
\
    el("receivedInfoBody").innerHTML = data.items.map(function(item, index) \{\
\
      const remaining = Math.max(0, Number(item.quantity) - Number(item.received_qty));\
\
      const disabled = remaining <= 0.000001 ? "disabled" : "";\
\
      return '<tr data-po-item-id="' + escapeText(item.id) + '"><td>' + (index + 1) + '</td><td>' + escapeText(item.item_name) +\
\
        '<div class="muted">Ordered: ' + item.quantity + ' ' + escapeText(item.unit) + '</div></td>' +\
\
        '<td><input class="po-input receiveQty" type="number" min="0" max="' + remaining + '" step="0.001" value="" placeholder="Max: ' + remaining + '" ' + disabled + ' oninput="updateReceivedTotals()"></td>' +\
\
        '<td><input class="po-input receiveRate" type="number" min="0" step="0.01" value="' + (item.rate_pending ? '' : item.rate) + '" placeholder="Enter actual rate" ' + disabled + ' oninput="updateReceivedTotals()"></td>' +\
\
        '<td class="receiveLineTotal">' + (item.rate_pending ? 'Enter actual rate' : money(remaining * Number(item.rate))) + '</td>' +\
\
        '<td class="' + (remaining > 0 ? 'po-diff' : 'po-ok') + '">' + remaining + ' ' + escapeText(item.unit) + '</td></tr>';\
\
    \}).join("");\
\
    el("receivedTax").value = "0";\
\
    updateReceivedTotals();\
\
    el("receivePOContent").classList.remove("hidden");\
\
    renderReceiptHistory(data);\
\
  \} catch (error) \{ el("receivePOInfo").textContent = error.message; \}\
\
\}\
\
 \
\
function updateReceivedTotals() \{\
  let total = 0;\
  const currentRows = document.querySelectorAll("#receivedInfoBody tr[data-po-item-id]");\
  let hasAnyReceipt = false;\
  const reportRows = [];\
\
  if (!selectedPurchaseOrderData) return;\
\
  const savedReceiptTotals = new Map();\
  (selectedPurchaseOrderData.receipt_items || []).forEach(function(ri) \{\
    const current = savedReceiptTotals.get(ri.po_item_id) || \{ qty: 0, amount: 0 \};\
    current.qty += Number(ri.received_qty || 0);\
    current.amount += Number(ri.amount || 0);\
    savedReceiptTotals.set(ri.po_item_id, current);\
  \});\
\
  currentRows.forEach(function(row) \{\
    const qty = Number(row.querySelector(".receiveQty").value || 0);\
    const rate = Number(row.querySelector(".receiveRate").value || 0);\
    const amount = qty * rate;\
    total += amount;\
    row.querySelector(".receiveLineTotal").textContent = money(amount);\
    if (qty > 0) hasAnyReceipt = true;\
  \});\
\
  total += Number(el("receivedTax").value || 0);\
  el("receivedGrandTotal").value = total.toFixed(2);\
\
  (selectedPurchaseOrderData.items || []).forEach(function(item) \{\
    const row = document.querySelector('#receivedInfoBody tr[data-po-item-id="' + item.id + '"]');\
    const currentQty = row ? Number(row.querySelector(".receiveQty").value || 0) : 0;\
    const currentRate = row ? Number(row.querySelector(".receiveRate").value || 0) : Number(item.rate);\
    const previous = savedReceiptTotals.get(item.id) || \{ qty: 0, amount: 0 \};\
    const totalReceivedQty = previous.qty + currentQty;\
    const remaining = Math.max(0, Number(item.quantity) - totalReceivedQty);\
    const currentAmount = currentQty * currentRate;\
    const totalReceivedAmount = previous.amount + currentAmount;\
    const averageRate = totalReceivedQty > 0 ? totalReceivedAmount / totalReceivedQty : Number(item.rate);\
    const priceDifference = totalReceivedQty > 0 && !item.rate_pending ? averageRate - Number(item.rate) : 0;\
    const amountDifference = priceDifference * totalReceivedQty;\
\
    if (previous.qty > 0 || currentQty > 0) hasAnyReceipt = true;\
\
    if (remaining > 0.000001 || Math.abs(priceDifference) > 0.009) \{\
      const reasons = [];\
      if (remaining > 0.000001) \{\
        reasons.push('<span class="po-diff">Pending quantity: ' +\
          remaining.toFixed(3).replace(/\\.?0+$/, "") + ' ' + escapeText(item.unit) + '</span>');\
      \}\
      if (Math.abs(priceDifference) > 0.009) \{\
        reasons.push('<span class="po-diff">Rate difference: ' +\
          money(priceDifference) + ' per ' + escapeText(item.unit) +\
          ' (' + (priceDifference > 0 ? 'Higher' : 'Lower') + ')</span>');\
        reasons.push('<span>Amount impact: ' + money(amountDifference) + '</span>');\
      \}\
      reportRows.push('<tr><td>' + escapeText(item.item_name) + '</td><td>' +\
        item.quantity + ' ' + escapeText(item.unit) + '</td><td>' +\
        totalReceivedQty.toFixed(3).replace(/\\.?0+$/, "") + ' ' + escapeText(item.unit) +\
        '</td><td>' + (item.rate_pending ? 'Not quoted' : money(item.rate)) + '</td><td>' +\
        (totalReceivedQty > 0 ? money(averageRate) : '\'97') +\
        '</td><td>' + reasons.join('<br>') + '</td></tr>');\
    \}\
  \});\
\
  const report = el("poVariationReport");\
  if (!hasAnyReceipt || !reportRows.length) \{\
    report.classList.add("hidden");\
    report.innerHTML = "";\
    return;\
  \}\
\
  report.classList.remove("hidden");\
  report.innerHTML =\
    '<h3>Variation / Pending Report</h3>' +\
    '<p class="muted">Only pending quantities or differences from the ordered rate are listed.</p>' +\
    '<div class="tablewrap"><table><thead><tr><th>Item</th><th>Ordered Qty</th><th>Total Received</th><th>Ordered Rate</th><th>Actual Average Rate</th><th>Variation</th></tr></thead><tbody>' +\
    reportRows.join("") + '</tbody></table></div>';\
\}\
\
async function savePurchaseReceipt() \{\
\
  if (!selectedPurchaseOrderData) return;\
\
  const button = el("saveReceiptBtn");\
\
  button.disabled = true;\
\
  try \{\
\
    const items = Array.from(document.querySelectorAll("#receivedInfoBody tr[data-po-item-id]")).map(function(row) \{\
\
      return \{ po_item_id: row.dataset.poItemId,\
\
        received_qty: row.querySelector(".receiveQty").value,\
\
        rate: row.querySelector(".receiveRate").value \};\
\
    \}).filter(function(item) \{ return Number(item.received_qty) > 0; \});\
\
    const result = await api("/api/admin/purchase-orders/" + encodeURIComponent(selectedPurchaseOrderData.order.id) + "/receipts", \{\
\
      method: "POST", body: JSON.stringify(\{ received_date: el("receivedDate").value,\
\
        tax_amount: el("receivedTax").value || 0, items: items \})\
\
    \});\
\
    alert("Received information saved successfully. PO status: " + result.status.replace(/_/g, " ") + ".");\
\
    const savedPOId = selectedPurchaseOrderData.order.id;\
\
    await refreshDashboardSnapshot();\
    await loadPurchaseOrderHistory();\
    showTab("purchaseOrders", \{ skipPurchaseOrderRefresh: true \});\
    await showOrderSubTab("receive", savedPOId);\
\
  \} catch (error) \{ alert(error.message); \}\
\
  finally \{ button.disabled = false; \}\
\
\}\
\
 \
\
function renderReceiptHistory(data) \{\
\
  const box = el("receiptHistory");\
\
  if (!data.receipts.length) \{ box.innerHTML = '<p class="muted">No receipt entries saved yet.</p>'; return; \}\
\
  box.innerHTML = '<h3>Previous Receipt History</h3><div class="tablewrap"><table><thead><tr><th>Received Date</th><th>Items Value</th><th>Tax</th><th>Grand Total</th></tr></thead><tbody>' +\
\
    data.receipts.map(function(r) \{ return '<tr><td>' + escapeText(r.received_date) + '</td><td>' + money(r.items_amount) + '</td><td>' + money(r.tax_amount) + '</td><td>' + money(r.grand_total) + '</td></tr>'; \}).join("") + '</tbody></table></div>';\
\
\}\
\
 \
\
function printSelectedPurchaseOrder() \{\
  if (!selectedPurchaseOrderData) return;\
\
  const data = selectedPurchaseOrderData;\
  const po = data.order;\
  const receivedMap = new Map();\
\
  data.items.forEach(function(item) \{\
    receivedMap.set(item.id, \{\
      qty: Number(item.received_qty || 0),\
      value: 0,\
      rate: Number(item.rate || 0)\
    \});\
  \});\
\
  (data.receipt_items || []).forEach(function(ri) \{\
    const current = receivedMap.get(ri.po_item_id);\
    if (current) current.value += Number(ri.amount || 0);\
  \});\
\
  receivedMap.forEach(function(received) \{\
    if (received.qty > 0) received.rate = received.value / received.qty;\
  \});\
\
  const receivedDates = Array.from(new Set((data.receipts || []).map(function(r) \{\
    return r.received_date;\
  \}))).sort();\
  const latestDate = receivedDates.length ? receivedDates.join(", ") : "Not received yet";\
\
  const orderedRows = data.items.map(function(item, i) \{\
    return '<tr><td>' + (i + 1) + '</td><td>' + escapeText(item.item_name) +\
      '</td><td>' + item.quantity + ' ' + escapeText(item.unit) +\
      '</td><td>' + (item.rate_pending ? 'Not quoted' : money(item.rate)) + '</td><td>' + (item.rate_pending ? 'Pending' : money(item.amount)) + '</td></tr>';\
  \}).join("");\
\
  const receivedRows = data.items.map(function(item, i) \{\
    const received = receivedMap.get(item.id);\
    return '<tr><td>' + (i + 1) + '</td><td>' + escapeText(item.item_name) +\
      '</td><td>' + received.qty + ' ' + escapeText(item.unit) +\
      '</td><td>' + (received.qty > 0 ? money(received.rate) : '\'97') +\
      '</td><td>' + money(received.value) + '</td></tr>';\
  \}).join("");\
\
  const orderedSubtotal = data.items.reduce(function(sum, x) \{\
    return sum + Number(x.amount || 0);\
  \}, 0);\
  const receivedSubtotal = (data.receipts || []).reduce(function(sum, x) \{\
    return sum + Number(x.items_amount || 0);\
  \}, 0);\
  const receivedTax = (data.receipts || []).reduce(function(sum, x) \{\
    return sum + Number(x.tax_amount || 0);\
  \}, 0);\
\
  const variationRows = [];\
  data.items.forEach(function(item) \{\
    const received = receivedMap.get(item.id);\
    const pending = Math.max(0, Number(item.quantity) - received.qty);\
    const actualRate = received.qty > 0 ? received.value / received.qty : 0;\
    const rateDiff = received.qty > 0 && !item.rate_pending ? actualRate - Number(item.rate) : 0;\
    if (pending > 0.000001 || Math.abs(rateDiff) > 0.009) \{\
      const notes = [];\
      if (pending > 0.000001) notes.push('Pending quantity: ' + pending.toFixed(3).replace(/\\.?0+$/, "") + ' ' + escapeText(item.unit));\
      if (Math.abs(rateDiff) > 0.009) \{\
        notes.push('Rate difference: ' + money(rateDiff) + ' per ' + escapeText(item.unit));\
        notes.push('Amount impact: ' + money(rateDiff * received.qty));\
      \}\
      variationRows.push('<tr><td>' + escapeText(item.item_name) +\
        '</td><td>' + item.quantity + ' ' + escapeText(item.unit) +\
        '</td><td>' + received.qty + ' ' + escapeText(item.unit) +\
        '</td><td>' + (item.rate_pending ? 'Not quoted' : money(item.rate)) +\
        '</td><td>' + (received.qty > 0 ? money(actualRate) : '\'97') +\
        '</td><td>' + notes.join('<br>') + '</td></tr>');\
    \}\
  \});\
\
  const hasSavedReceipt = (data.receipts || []).length > 0 || data.items.some(function(item) \{\
    return Number(item.received_qty || 0) > 0;\
  \});\
  const variationSection = hasSavedReceipt && variationRows.length\
    ? '<h3>3. VARIATION / PENDING REPORT</h3>' +\
      '<p>Only pending quantities or differences from the ordered rate are listed.</p>' +\
      '<table><thead><tr><th>Item</th><th>Ordered Qty</th><th>Total Received</th><th>Ordered Rate</th><th>Actual Average Rate</th><th>Variation</th></tr></thead><tbody>' +\
      variationRows.join("") + '</tbody></table>'\
    : '';\
\
  const win = window.open("", "_blank");\
  if (!win) \{\
    alert("Please allow popups to print or save the Purchase Order as PDF.");\
    return;\
  \}\
\
  win.document.write('<!doctype html><html><head><title>' + escapeText(po.po_number) +\
    '</title><style>body\{font:13px Arial;color:#111;padding:28px\}h1\{text-align:center;font-size:22px;margin:0 0 22px\}h3\{margin:24px 0 8px\}table\{width:100%;border-collapse:collapse;margin:8px 0 16px;page-break-inside:auto\}tr\{page-break-inside:avoid\}th,td\{border:1px solid #777;padding:8px;text-align:left;vertical-align:top\}th\{background:#eee\}.meta\{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:18px 0\}.totals td\{font-weight:bold\}.date\{margin:18px 0\}@media print\{body\{padding:10mm\}\}</style></head><body>' +\
    '<h1>PURCHASE ORDER</h1><div class="meta"><div><b>PO Number:</b> ' + escapeText(po.po_number) +\
    '<br><b>Vendor:</b> ' + escapeText(po.vendor_name) + '</div><div><b>Phone:</b> ' +\
    escapeText(po.vendor_phone) + '<br><b>Ordered Date:</b> ' + escapeText(po.order_date) +\
    '</div></div><h3>1. ORDER DETAILS</h3><table><thead><tr><th>Sr. No.</th><th>Items Name</th><th>Qty</th><th>Price</th><th>Total</th></tr></thead><tbody>' +\
    orderedRows + '<tr class="totals"><td colspan="4">Tax</td><td>' + money(po.tax_amount) +\
    '</td></tr><tr class="totals"><td colspan="4">Grand Total</td><td>' + money(po.total_amount) +\
    '</td></tr></tbody></table><h3>2. ORDER RECEIVED INFORMATION</h3><div class="date"><b>Order Received Date(s):</b> ' +\
    escapeText(latestDate) + '</div><table><thead><tr><th>Sr. No.</th><th>Items Name</th><th>Qty</th><th>Price</th><th>Total</th></tr></thead><tbody>' +\
    receivedRows + '<tr class="totals"><td colspan="4">Tax</td><td>' + money(receivedTax) +\
    '</td></tr><tr class="totals"><td colspan="4">Grand Total</td><td>' + money(receivedSubtotal + receivedTax) +\
    '</td></tr></tbody></table>' + variationSection +\
    '<script>window.onload=function()\{window.print()\}<\\/script></body></html>');\
  win.document.close();\
\}\
\
async function saveVendor() \{\
\
  const name = el("vendorNameInput").value.trim();\
\
  const phone = el("vendorPhoneInput").value.trim();\
\
 \
\
  if (!name || !/^\\d\{10\}$/.test(phone)) \{\
\
    alert("Enter vendor name and valid 10-digit phone number.");\
\
    return;\
\
  \}\
\
 \
\
  try \{\
\
    if (editingVendorId) \{\
\
      await api("/api/admin/vendors/" +\
\
        encodeURIComponent(editingVendorId), \{\
\
          method: "PATCH",\
\
          body: JSON.stringify(\{ name: name, phone: phone \})\
\
        \});\
\
    \} else \{\
\
      await api("/api/admin/vendors", \{\
\
        method: "POST",\
\
        body: JSON.stringify(\{ name: name, phone: phone \})\
\
      \});\
\
    \}\
\
 \
\
    editingVendorId = null;\
\
    el("vendorNameInput").value = "";\
\
    el("vendorPhoneInput").value = "";\
\
    el("vendorSaveBtn").textContent = "Add Vendor";\
\
    el("vendorCancelBtn").classList.add("hidden");\
\
 \
\
    await loadVendors();\
\
    alert("Vendor saved successfully.");\
\
  \} catch (error) \{\
\
    alert(error.message);\
\
  \}\
\
\}\
\
 \
\
function editVendorPrompt(id) \{\
\
  const vendor = orderVendors.find(function(v) \{\
\
    return v.id === id;\
\
  \});\
\
 \
\
  if (!vendor) return;\
\
 \
\
  editingVendorId = id;\
\
  el("vendorNameInput").value = vendor.name;\
\
  el("vendorPhoneInput").value = vendor.phone;\
\
  el("vendorSaveBtn").textContent = "Update Vendor";\
\
  el("vendorCancelBtn").classList.remove("hidden");\
\
 \
\
  el("vendorNameInput").scrollIntoView(\{\
\
    behavior: "smooth",\
\
    block: "center"\
\
  \});\
\
\}\
\
 \
\
function cancelVendorEdit() \{\
\
  editingVendorId = null;\
\
  el("vendorNameInput").value = "";\
\
  el("vendorPhoneInput").value = "";\
\
  el("vendorSaveBtn").textContent = "Add Vendor";\
\
  el("vendorCancelBtn").classList.add("hidden");\
\
\}\
\
 \
\
async function removeVendor(id) \{\
\
  const vendor = orderVendors.find(function(v) \{\
\
    return v.id === id;\
\
  \});\
\
 \
\
  if (!vendor) return;\
\
 \
\
  if (!confirm("Delete vendor " + vendor.name + "?")) return;\
\
 \
\
  try \{\
\
    await api("/api/admin/vendors/" + encodeURIComponent(id), \{\
\
      method: "DELETE"\
\
    \});\
\
 \
\
    await loadVendors();\
\
    alert("Vendor deleted.");\
\
  \} catch (error) \{\
\
    alert(error.message);\
\
  \}\
\
\}\
\
function escapeRateHTML(value) \{\
\
  return String(value == null ? "" : value)\
\
    .replace(/&/g, "&amp;")\
\
    .replace(/</g, "&lt;")\
\
    .replace(/>/g, "&gt;")\
\
    .replace(/"/g, "&quot;")\
\
    .replace(/'/g, "&#39;");\
\
\}\
\
 \
\
function money(value) \{\
\
  if (value === null || value === undefined || value === "") return "\'97";\
\
  return "\uc0\u8377 " + Number(value).toFixed(2);\
\
\}\
\
 \
\
function rateDifference(rate, existing) \{\
\
  if (existing === null || existing === undefined || existing === "") \{\
\
    return '<span class="muted">No existing rate</span>';\
\
  \}\
\
 \
\
  var difference = Number(rate) - Number(existing);\
\
  var percent = Number(existing) === 0 ? 0 :\
\
    (difference / Number(existing)) * 100;\
\
 \
\
  if (difference > 0) \{\
\
    return '<span style="color:#dc2626;font-weight:600">Higher by ' +\
\
      money(difference) + ' (' + percent.toFixed(2) + '%)</span>';\
\
  \}\
\
 \
\
  if (difference < 0) \{\
\
    return '<span style="color:#16a34a;font-weight:600">Lower by ' +\
\
      money(Math.abs(difference)) + ' (' +\
\
      Math.abs(percent).toFixed(2) + '%)</span>';\
\
  \}\
\
 \
\
  return '<span style="color:#16a34a;font-weight:600">Same rate</span>';\
\
\}\
\
 \
\
var rateComparisonData = \{\
\
  products: [],\
\
  vendors: [],\
\
  rates: []\
\
\};\
\
 \
\
function latestRateMap() \{\
\
  var map = new Map();\
\
 \
\
  rateComparisonData.rates.forEach(function(rate) \{\
\
    var key = rate.product_id + "|" + rate.vendor_id;\
\
    if (!map.has(key)) map.set(key, rate);\
\
  \});\
\
 \
\
  return map;\
\
\}\
\
 \
\
async function loadRateComparison(throwOnError) \{\
\
  var matrix = el("rateComparisonMatrix");\
\
  if (!matrix) return;\
\
 \
\
  try \{\
\
    var data = await api("/api/rate-comparison");\
\
 \
\
    rateComparisonData = \{\
\
      products: data.products || [],\
\
      vendors: data.vendors || [],\
\
      rates: data.rates || []\
\
    \};\
\
 \
\
    renderRateComparison();\
\
  \} catch (error) \{\
    matrix.innerHTML =\
      '<p class="muted">Unable to load rate comparison: ' +\
      escapeText(error.message || "Please try again.") + '</p>';\
    if (throwOnError) throw error;\
  \}\
\
\}\
\
 \
\
function renderRateComparison() \{\
\
  var products = rateComparisonData.products;\
\
  var vendors = rateComparisonData.vendors;\
\
  var latest = latestRateMap();\
\
 \
\
  var productSelect = el("rateQuoteProduct");\
\
  var vendorSelect = el("rateQuoteVendor");\
\
 \
\
  if (productSelect) \{\
\
    var selectedProduct = productSelect.value;\
\
    productSelect.innerHTML = '<option value="">Select Product</option>';\
\
 \
\
    products.forEach(function(p) \{\
\
      productSelect.innerHTML += '<option value="' +\
\
        escapeRateHTML(p.id) + '">' +\
\
        escapeRateHTML(p.name) + '</option>';\
\
    \});\
\
 \
\
    productSelect.value = selectedProduct;\
\
  \}\
\
 \
\
  if (vendorSelect) \{\
\
    var selectedVendor = vendorSelect.value;\
\
    vendorSelect.innerHTML = '<option value="">Select Vendor</option>';\
\
 \
\
    vendors.forEach(function(v) \{\
\
      vendorSelect.innerHTML += '<option value="' +\
\
        escapeRateHTML(v.id) + '">' +\
\
        escapeRateHTML(v.name) + '</option>';\
\
    \});\
\
 \
\
    vendorSelect.value = selectedVendor;\
\
  \}\
\
 \
\
  var matrix = el("rateComparisonMatrix");\
\
 \
\
  if (!products.length) \{\
\
    matrix.innerHTML = '<p class="muted">No products added yet.</p>';\
\
  \} else \{\
\
    var matrixHTML = '<table><thead><tr>' +\
\
      '<th>Product</th><th>Existing Rate</th>';\
\
 \
\
    vendors.forEach(function(v) \{\
\
      matrixHTML += '<th>' + escapeRateHTML(v.name) + '</th>';\
\
    \});\
\
 \
\
    matrixHTML += '</tr></thead><tbody>';\
\
 \
\
    products.forEach(function(p) \{\
\
      matrixHTML += '<tr><td><strong>' +\
\
        escapeRateHTML(p.name) + '</strong><br><small>' +\
\
        escapeRateHTML(p.unit) + '</small></td><td>' +\
\
        money(p.existing_rate) + '</td>';\
\
 \
\
      vendors.forEach(function(v) \{\
\
        var r = latest.get(p.id + "|" + v.id);\
\
 \
\
        if (r) \{\
\
          matrixHTML += '<td><strong>' + money(r.rate) +\
\
            '</strong><br><small>' + escapeRateHTML(r.rate_date) +\
\
            '</small><br>' +\
\
            rateDifference(r.rate, p.existing_rate) + '</td>';\
\
        \} else \{\
\
          matrixHTML += '<td>\'97</td>';\
\
        \}\
\
      \});\
\
 \
\
      matrixHTML += '</tr>';\
\
    \});\
\
 \
\
    matrix.innerHTML = matrixHTML + '</tbody></table>';\
\
  \}\
\
 \
\
  var productTable = el("rateProductsTable");\
\
 \
\
  if (products.length) \{\
\
    var productHTML = '<table><thead><tr>' +\
\
      '<th>Product</th><th>Unit</th><th>Existing Rate</th>' +\
\
      '<th>Action</th></tr></thead><tbody>';\
\
 \
\
    products.forEach(function(p) \{\
\
      productHTML += '<tr><td>' + escapeRateHTML(p.name) +\
\
        '</td><td>' + escapeRateHTML(p.unit) +\
\
        '</td><td>' + money(p.existing_rate) +\
\
        '</td><td><button type="button" onclick="editRateProduct(\\'' +\
\
        encodeURIComponent(p.id) + '\\')">Edit</button></td></tr>';\
\
    \});\
\
 \
\
    productTable.innerHTML = productHTML + '</tbody></table>';\
\
  \} else \{\
\
    productTable.innerHTML = '<p class="muted">No products added.</p>';\
\
  \}\
\
 \
\
  var historyTable = el("rateHistoryTable");\
\
 \
\
  if (rateComparisonData.rates.length) \{\
\
    var historyHTML = '<table><thead><tr>' +\
\
      '<th>Date</th><th>Product</th><th>Vendor</th>' +\
\
      '<th>Rate</th><th>Notes</th></tr></thead><tbody>';\
\
 \
\
    rateComparisonData.rates.forEach(function(r) \{\
\
      historyHTML += '<tr><td>' + escapeRateHTML(r.rate_date) +\
\
        '</td><td>' + escapeRateHTML(r.product_name) +\
\
        '</td><td>' + escapeRateHTML(r.vendor_name) +\
\
        '</td><td>' + money(r.rate) +\
\
        '</td><td>' + escapeRateHTML(r.notes || "\'97") +\
\
        '</td></tr>';\
\
    \});\
\
 \
\
    historyTable.innerHTML = historyHTML + '</tbody></table>';\
\
  \} else \{\
\
    historyTable.innerHTML = '<p class="muted">No rate history available.</p>';\
\
  \}\
\
\}\
\
 \
\
function resetRateProductForm() \{\
\
  el("rateProductName").value = "";\
\
  el("rateProductUnit").value = "Kg";\
\
  el("rateExistingRate").value = "";\
\
  el("rateProductEditId").value = "";\
\
  el("rateProductSaveBtn").textContent = "Save Product";\
\
\}\
\
 \
\
async function saveRateProduct(event) \{\
\
  event.preventDefault();\
\
 \
\
  var id = el("rateProductEditId").value;\
\
 \
\
  var body = \{\
\
    name: el("rateProductName").value.trim(),\
\
    unit: el("rateProductUnit").value.trim(),\
\
    existing_rate: el("rateExistingRate").value\
\
  \};\
\
 \
\
  try \{\
\
    await api(\
\
      id ? "/api/admin/rate-products/" + encodeURIComponent(id) :\
\
        "/api/admin/rate-products",\
\
      \{\
\
        method: id ? "PATCH" : "POST",\
\
        body: JSON.stringify(body)\
\
      \}\
\
    );\
\
 \
\
    resetRateProductForm();\
\
    await loadRateComparison();\
\
    alert("Product saved successfully.");\
\
  \} catch (error) \{\
\
    alert(error.message || "Unable to save product.");\
\
  \}\
\
\}\
\
 \
\
function editRateProduct(id) \{\
\
  id = decodeURIComponent(id);\
\
 \
\
  var p = rateComparisonData.products.find(function(item) \{\
\
    return item.id === id;\
\
  \});\
\
 \
\
  if (!p) return;\
\
 \
\
  el("rateProductName").value = p.name;\
\
  el("rateProductUnit").value = p.unit;\
\
  el("rateExistingRate").value =\
\
    p.existing_rate == null ? "" : p.existing_rate;\
\
  el("rateProductEditId").value = p.id;\
\
  el("rateProductSaveBtn").textContent = "Update Product";\
\
 \
\
  el("rateProductName").scrollIntoView(\{\
\
    behavior: "smooth",\
\
    block: "center"\
\
  \});\
\
\}\
\
 \
\
async function saveVendorRate(event) \{\
\
  event.preventDefault();\
\
 \
\
  var body = \{\
\
    product_id: el("rateQuoteProduct").value,\
\
    vendor_id: el("rateQuoteVendor").value,\
\
    rate: el("rateQuoteAmount").value,\
\
    rate_date: el("rateQuoteDate").value,\
\
    notes: el("rateQuoteNotes").value.trim()\
\
  \};\
\
 \
\
  try \{\
\
    await api("/api/admin/vendor-rates", \{\
\
      method: "POST",\
\
      body: JSON.stringify(body)\
\
    \});\
\
 \
\
    el("rateQuoteAmount").value = "";\
\
    el("rateQuoteNotes").value = "";\
\
 \
\
    await loadRateComparison();\
\
    alert("Vendor rate saved successfully.");\
\
  \} catch (error) \{\
\
    alert(error.message || "Unable to save vendor rate.");\
\
  \}\
\
\}\
\
 \
\
function openExportDialog() \{\
  const dialog = el("exportDialog");\
  if (dialog) dialog.classList.remove("hidden");\
\}\
\
function closeExportDialog() \{\
  const dialog = el("exportDialog");\
  if (dialog) dialog.classList.add("hidden");\
\}\
\
async function downloadSelectedExcel() \{\
  const button = el("exportDownloadBtn");\
  const message = el("exportMessage");\
  const selected = document.querySelector('input[name="exportType"]:checked');\
  const type = selected ? selected.value : "inventory";\
  if (button) \{\
    button.disabled = true;\
    button.textContent = "Preparing...";\
  \}\
  if (message) message.textContent = "Preparing your CSV file...";\
\
  try \{\
    if (type === "rates") \{\
      if (!rateComparisonData.products.length) await loadRateComparison(true);\
      downloadRateCSV();\
      closeExportDialog();\
      return;\
    \}\
\
    if (!dashboardData || !Array.isArray(dashboardData.items)) \{\
      dashboardData = await api("/api/dashboard");\
      transactionRowsCache = Array.isArray(dashboardData.transactions) ? dashboardData.transactions.slice() : [];\
    \}\
\
    const rows = [[\
      "Record Type", "Date", "Item", "Category", "Unit", "Opening Stock",\
      "Transaction Type", "Quantity", "Balance After", "Current Stock", "Minimum Stock", "Notes"\
    ]];\
\
    (dashboardData.items || []).forEach(function(item) \{\
      rows.push([\
        "Inventory Item", "", item.name || "", item.category || "", item.unit || "Piece",\
        item.opening_stock ?? "", "", "", "", item.current_stock ?? "",\
        item.minimum_stock ?? "", ""\
      ]);\
    \});\
\
    (transactionRowsCache || []).forEach(function(transaction) \{\
      rows.push([\
        "Stock Transaction", transaction.transaction_date || "", transaction.item_name || "",\
        "", transaction.unit || "Piece", "", transaction.transaction_type || "",\
        transaction.quantity ?? "", transaction.balance_after ?? "", "", "",\
        transaction.notes || ""\
      ]);\
    \});\
\
    const csv = rows.map(function(row) \{\
      return row.map(function(value) \{\
        return '"' + String(value == null ? "" : value).replace(/"/g, '""') + '"';\
      \}).join(",");\
    \}).join(String.fromCharCode(13, 10));\
\
    const blob = new Blob([String.fromCharCode(65279) + csv], \{ type: "text/csv;charset=utf-8;" \});\
    const objectURL = URL.createObjectURL(blob);\
    const link = document.createElement("a");\
    link.href = objectURL;\
    link.download = "Inventory-and-Stock-Transactions.csv";\
    document.body.appendChild(link);\
    link.click();\
    link.remove();\
    URL.revokeObjectURL(objectURL);\
    closeExportDialog();\
  \} catch (error) \{\
    console.error("Export failed:", error);\
    if (message) message.textContent = error.message || "Unable to prepare the CSV file.";\
    alert(error.message || "Unable to prepare the CSV file.");\
  \} finally \{\
    if (button) \{\
      button.disabled = false;\
      button.textContent = "Download CSV";\
    \}\
  \}\
\}\
\
function downloadRateCSV() \{\
\
  var products = rateComparisonData.products;\
\
  var vendors = rateComparisonData.vendors;\
\
  var latest = latestRateMap();\
\
 \
\
  var rows = [\
\
    ["Product", "Unit", "Existing Rate"].concat(\
\
      vendors.map(function(v) \{\
\
        return v.name;\
\
      \})\
\
    )\
\
  ];\
\
 \
\
  products.forEach(function(p) \{\
\
    var row = [\
\
      p.name,\
\
      p.unit,\
\
      p.existing_rate == null ? "" : p.existing_rate\
\
    ];\
\
 \
\
    vendors.forEach(function(v) \{\
\
      var r = latest.get(p.id + "|" + v.id);\
\
      row.push(r ? r.rate : "");\
\
    \});\
\
 \
\
    rows.push(row);\
\
  \});\
\
 \
\
  var csv = rows.map(function(row) \{\
\
    return row.map(function(value) \{\
\
      return '"' + String(value == null ? "" : value)\
\
        .replace(/"/g, '""') + '"';\
\
    \}).join(",");\
\
  \}).join(String.fromCharCode(13, 10));\
\
 \
\
  var blob = new Blob(\
\
    [String.fromCharCode(65279) + csv],\
\
    \{ type: "text/csv;charset=utf-8;" \}\
\
  );\
\
 \
\
  var link = document.createElement("a");\
\
  var objectURL = URL.createObjectURL(blob);\
\
 \
\
  link.href = objectURL;\
\
  link.download = "Rate-Comparison.csv";\
\
  link.click();\
\
 \
\
  URL.revokeObjectURL(objectURL);\
\
\}\
\
async function loadAIPurchasing(throwOnError) \{\
  const alertsBody = el("aiAlertsBody");\
  const rulesBody = el("aiRulesBody");\
  if (alertsBody) alertsBody.innerHTML = '<tr><td colspan="6">Loading alerts...</td></tr>';\
  if (rulesBody) rulesBody.innerHTML = '<tr><td colspan="7">Loading purchasing rules...</td></tr>';\
\
  const results = await Promise.allSettled([\
    api("/api/ai/alerts"),\
    api("/api/admin/purchase-rules"),\
    loadAIDrafts()\
  ]);\
\
  const alertResult = results[0];\
  const ruleResult = results[1];\
\
  if (alertResult.status === "fulfilled") \{\
    const alertData = alertResult.value;\
    const alerts = alertData.alerts || [];\
    if (el("aiOpenAlerts")) el("aiOpenAlerts").textContent = String(alerts.length);\
    if (el("aiLastCheck")) \{\
      el("aiLastCheck").textContent = alertData.last_safety_check?.completed_at\
        ? new Date(alertData.last_safety_check.completed_at.replace(" ", "T") + "Z").toLocaleString()\
        : "Not run yet";\
    \}\
    if (alertsBody) \{\
      alertsBody.innerHTML = alerts.map(function(a) \{\
        return '<tr><td>' + escapeText(a.item_name) + '</td><td>' +\
          (a.alert_type === "minimum_stock" ? '<span class="low">Minimum stock</span>' : 'Early warning') +\
          '</td><td>' + escapeText(String(a.current_stock)) + ' ' + escapeText(a.unit) +\
          '</td><td>' + escapeText(String(a.threshold_stock)) + ' ' + escapeText(a.unit) +\
          '</td><td>' + escapeText(a.message) + '</td><td>' +\
          (currentUser?.role === "admin"\
            ? '<button type="button" class="secondary" data-ai-alert-action="acknowledge" data-alert-id="' + escapeText(a.id) + '">Acknowledge</button>'\
            : '\'97') + '</td></tr>';\
      \}).join("") || '<tr><td colspan="6">No open inventory alerts.</td></tr>';\
    \}\
  \} else if (alertsBody) \{\
    alertsBody.innerHTML = '<tr><td colspan="6">' +\
      escapeText(alertResult.reason?.message || "Could not load alerts. Please try again.") +\
      '</td></tr>';\
  \}\
\
  if (ruleResult.status === "fulfilled") \{\
    const ruleData = ruleResult.value;\
    const canEditRules = currentUser?.role === "admin";\
    if (rulesBody) \{\
      rulesBody.innerHTML = (ruleData.items || []).map(function(item) \{\
        const itemId = escapeText(item.item_id);\
        const bufferCell = canEditRules\
          ? '<input id="aiBuffer_' + itemId + '" type="number" min="0" step="0.01" value="' + Number(item.early_alert_buffer || 0) + '" style="width:100px">'\
          : Number(item.early_alert_buffer || 0);\
        const targetCell = canEditRules\
          ? '<input id="aiTarget_' + itemId + '" type="number" min="0" step="0.01" placeholder="Not set" value="' + (item.target_stock == null ? '' : Number(item.target_stock)) + '" style="width:110px">'\
          : (item.target_stock == null ? 'Not set' : item.target_stock);\
        const enabledCell = canEditRules\
          ? '<input id="aiEnabled_' + itemId + '" type="checkbox" ' + (Number(item.is_enabled) === 1 ? 'checked' : '') + '>'\
          : (Number(item.is_enabled) === 1 ? 'Yes' : 'No');\
        const actionCell = canEditRules\
          ? '<button type="button" class="secondary" data-ai-rule-save="' + itemId + '">Save</button>'\
          : '\'97';\
        return '<tr><td>' + escapeText(item.name) + '</td><td>' +\
          escapeText(String(item.current_stock)) + ' ' + escapeText(item.unit) +\
          '</td><td>' + escapeText(String(item.minimum_stock)) + '</td><td>' + bufferCell +\
          '</td><td>' + targetCell + '</td><td>' + enabledCell +\
          '</td><td>' + actionCell + '</td></tr>';\
      \}).join("") || '<tr><td colspan="7">No active inventory items.</td></tr>';\
    \}\
  \} else if (rulesBody) \{\
    rulesBody.innerHTML = '<tr><td colspan="7">' +\
      escapeText(ruleResult.reason?.message || "Could not load purchasing rules. Please try again.") +\
      '</td></tr>';\
  \}\
\
  const monitorButton = el("runAIMonitorBtn");\
  if (monitorButton) monitorButton.classList.toggle("hidden", currentUser?.role !== "admin");\
\
  const failures = results.filter(function(result) \{ return result.status === "rejected"; \});\
  if (failures.length) \{\
    failures.forEach(function(result) \{\
      console.error("AI Purchasing data load failed:", result.reason);\
    \});\
    if (throwOnError) \{\
      throw new Error(failures.map(function(result) \{\
        return result.reason?.message || "One AI Purchasing section could not be refreshed.";\
      \}).join("; "));\
    \}\
  \}\
\}\
\
async function saveAIRule(itemId) \{\
  const buffer = Number(el("aiBuffer_" + itemId).value);\
  const targetRaw = el("aiTarget_" + itemId).value;\
  const target = targetRaw === "" ? null : Number(targetRaw);\
  if (!Number.isFinite(buffer) || buffer < 0 || (target !== null && (!Number.isFinite(target) || target < 0))) \{\
    alert("Enter valid non-negative values."); return;\
  \}\
  await api("/api/admin/purchase-rules/" + encodeURIComponent(itemId), \{\
    method: "PUT", body: JSON.stringify(\{\
      early_alert_buffer: buffer, target_stock: target,\
      is_enabled: el("aiEnabled_" + itemId).checked\
    \})\
  \});\
  await loadAIPurchasing();\
  alert("Purchasing rule saved.");\
\}\
\
async function acknowledgeAIAlert(alertId, button) \{\
  if (!alertId) return;\
  const originalText = button ? button.textContent : "Acknowledge";\
  if (button) \{\
    button.disabled = true;\
    button.textContent = "Saving...";\
  \}\
  try \{\
    const result = await api("/api/admin/ai/alerts/" + encodeURIComponent(alertId) + "/acknowledge", \{\
      method: "POST"\
    \});\
    if (!result.success) throw new Error("The server did not confirm the alert update.");\
    await loadAIPurchasing();\
  \} catch (error) \{\
    if (button) \{\
      button.disabled = false;\
      button.textContent = originalText;\
    \}\
    alert(error.message || "Could not acknowledge this alert.");\
  \}\
\}\
\
async function runAIMonitorNow() \{\
  const button = el("runAIMonitorBtn");\
  if (!button || button.disabled) return;\
  button.disabled = true;\
  const oldText = button.textContent;\
  button.textContent = "Running...";\
  try \{\
    const result = await api("/api/admin/ai/run-monitor", \{ method: "POST" \});\
    await loadAIPurchasing();\
    alert("Safety check completed. " + result.checked + " items checked.");\
  \} catch (error) \{\
    alert(error.message || "The safety check could not be completed.");\
  \} finally \{\
    button.disabled = false;\
    button.textContent = oldText;\
  \}\
\}\
\
async function submitAIPurchaseCommand() \{\
  const box=el("aiPurchaseCommand"), out=el("aiCommandResult");\
  const command=box.value.trim(); if(!command)\{alert("Enter a purchase instruction.");return;\}\
  out.textContent="Preparing purchase draft...";\
  try \{\
    const result=await api("/api/admin/ai/drafts/command",\{method:"POST",body:JSON.stringify(\{command\})\});\
    out.textContent="Draft created for " + (result.item_count || 1) + " item(s) from " + result.vendor + ". " + (result.rate_missing ? "Some rates are missing; review before approval." : "Saved vendor rates were found.");\
    box.value=""; await loadAIDrafts();\
  \} catch(e) \{ out.textContent=e.message || "Could not create draft."; \}\
\}\
let aiDraftCache = [];\
\
async function loadAIDrafts(throwOnError) \{\
  const body = el("aiDraftsBody");\
  if (!body) return;\
  body.innerHTML = '<tr><td colspan="8">Loading purchase drafts...</td></tr>';\
  try \{\
    const data = await api("/api/admin/ai/drafts");\
    const drafts = data.drafts || [];\
    const items = data.items || [];\
\
    aiDraftCache = drafts.map(function(draft) \{\
      return Object.assign(\{\}, draft, \{\
        review_items: items.filter(function(item) \{ return item.draft_id === draft.id; \})\
      \});\
    \});\
\
    body.innerHTML = drafts.map(function(draft) \{\
      const rows = draft.review_items || [];\
      const product = rows.map(function(item) \{ return escapeText(item.item_name); \}).join(", ") || "\'97";\
      const qty = rows.map(function(item) \{\
        return escapeText(String(item.quantity)) + " " + escapeText(item.unit);\
      \}).join(", ") || "\'97";\
      const rate = rows.map(function(item) \{\
        return item.rate == null ? "Missing" : "\uc0\u8377 " + Number(item.rate).toFixed(2);\
      \}).join(", ") || "\'97";\
\
      let actions = "\'97";\
      if (draft.status === "awaiting_approval") \{\
        const safeId = escapeText(draft.id);\
        actions =\
          '<div class="ai-draft-actions">' +\
          '<button type="button" data-ai-draft-action="approve" data-draft-id="' + safeId + '">Approve &amp; Create PO</button>' +\
          '<button type="button" class="secondary ai-review-btn" data-ai-draft-action="review" data-draft-id="' + safeId + '">Review</button>' +\
          '<button type="button" class="secondary" data-ai-draft-action="reject" data-draft-id="' + safeId + '">Reject</button>' +\
          '</div>';\
      \} else if (draft.status === "approved" && draft.whatsapp_status !== "sent" && draft.po_id) \{\
        actions = '<div class="ai-draft-actions">' +\
          '<button type="button" class="secondary" data-ai-draft-action="open-whatsapp" data-draft-id="' + escapeText(draft.id) + '">Open WhatsApp</button>' +\
          '<button type="button" class="secondary" data-ai-draft-action="mark-sent" data-draft-id="' + escapeText(draft.id) + '">Mark as Sent</button>' +\
          '</div>';\
      \}\
\
      return '<tr><td>' + escapeText(draft.created_at || "") +\
        '</td><td>' + escapeText(draft.vendor_name || "") +\
        '</td><td>' + product +\
        '</td><td>' + qty +\
        '</td><td>' + rate +\
        '</td><td>' + escapeText(draft.status || "") +\
        '</td><td>' + escapeText(draft.whatsapp_status || "not_sent") +\
        (draft.whatsapp_error ? '<br><small>' + escapeText(draft.whatsapp_error) + '</small>' : '') +\
        '</td><td>' + actions + '</td></tr>';\
    \}).join("") || '<tr><td colspan="8">No purchase drafts yet.</td></tr>';\
  \} catch (error) \{\
    body.innerHTML = '<tr><td colspan="8">' +\
      escapeText(error.message || "Could not load purchase drafts. Please try again.") +\
      '</td></tr>';\
    throw error;\
  \}\
\}\
\
function closeAIDraftReview() \{\
  const dialog = el("aiDraftReviewDialog");\
  if (dialog) \{ dialog.classList.add("hidden"); dialog.style.display = ""; \}\
\}\
\
function buildAIOrderWhatsAppMessage(draft) \{\
  const items = draft.review_items || [];\
  let meta = \{\};\
  try \{ meta = JSON.parse(draft.notes || "\{\}"); \} catch (_) \{ meta = \{\}; \}\
  const itemLines = items.map(function(item,index) \{\
    return (index+1) + ". " + item.item_name + " - " + item.quantity + " " + item.unit;\
  \}).join("\\n");\
  const messageParts = [\
    "\uc0\u2358 \u2381 \u2352 \u2368  " + (draft.vendor_name || ""),\
    draft.po_number ? "Purchase Order: " + draft.po_number : "",\
    "\uc0\u2332 \u2351  \u2350 \u2366 \u2340 \u2366  \u2325 \u2368   \u55357 \u56911 \u55357 \u56911 \u55357 \u56842 ",\
    "",\
    "\uc0\u2361 \u2350 \u2375 \u2306  \u2349 \u2306 \u2337 \u2366 \u2352 \u2375  \u2350 \u2375 \u2306  \u2344 \u2367 \u2350 \u2381 \u2344 \u2354 \u2367 \u2326 \u2367 \u2340  \u2357 \u2360 \u2381 \u2340 \u2369 \u2323 \u2306  \u2325 \u2368  \u2310 \u2357 \u2358 \u2381 \u2351 \u2325 \u2340 \u2366  \u2361 \u2376 :-",\
    itemLines\
  ].filter(Boolean);\
  if (meta.delivery_date) messageParts.push("\uc0\u2310 \u2357 \u2358 \u2381 \u2351 \u2325  \u2337 \u2367 \u2354 \u2368 \u2357 \u2352 \u2368  \u2342 \u2367 \u2344 \u2366 \u2306 \u2325 : " + meta.delivery_date);\
  if (meta.delivery_time) messageParts.push("\uc0\u2310 \u2357 \u2358 \u2381 \u2351 \u2325  \u2337 \u2367 \u2354 \u2368 \u2357 \u2352 \u2368  \u2360 \u2350 \u2351 : " + meta.delivery_time);\
  messageParts.push(\
    "\uc0\u2351 \u2342 \u2367  \u2310 \u2357 \u2358 \u2381 \u2351 \u2325  \u2361 \u2379  \u2340 \u2379  \u2348 \u2367 \u2354  (\u2346 \u2370 \u2352 \u2381 \u2339  \u2351 \u2366  \u2310 \u2306 \u2358 \u2367 \u2325 )\u2311 \u2360  \u2344 \u2366 \u2350  \u2319 \u2357 \u2306  \u2346 \u2340 \u2375  \u2346 \u2352  \u2348 \u2344 \u2366 \u2319 \u2306 :-",\
    "Badri Bhagat Jhandewala Temple Society 10196, jhandewala pahadganj New Delhi- 110055",\
    "",\
    "Kindly send the RTGS details for payment along with the bill.",\
    "",\
    "\uc0\u2346 \u2361 \u2369 \u2306 \u2330  \u2325 \u2375  \u2360 \u2350 \u2351  \u2360 \u2306 \u2346 \u2352 \u2381 \u2325  \u2357 \u2381 \u2351 \u2325 \u2381 \u2340 \u2367 ",\
    "\uc0\u2358 \u2381 \u2352 \u2368  \u2357 \u2367 \u2349 \u2369 \u2352 \u2306 \u2332 \u2344   \u2342 \u2366 \u2360  \u2332 \u2368 -   9891510724, \u2319 \u2357 \u2306 ",\
    "\uc0\u2358 \u2381 \u2352 \u2368  \u2350 \u2344 \u2379 \u2332  \u2325 \u2369 \u2350 \u2366 \u2352  \u2327 \u2369 \u2346 \u2381 \u2340 \u2366  \u2332 \u2368  -  9540393848",\
    "",\
    "\uc0\u2325 \u2369 \u2354 \u2349 \u2370 \u2359 \u2339  \u2310 \u2361 \u2370 \u2332 \u2366  ",\
    "\uc0\u2360 \u2330 \u2367 \u2357 ",\
    "\uc0\u2333 \u2306 \u2337 \u2375 \u2357 \u2366 \u2354 \u2366  \u2342 \u2375 \u2357 \u2368  \u2350 \u2306 \u2342 \u2367 \u2352 ."\
  );\
  return messageParts.join("\\n");\
\}\
\
function getVendorWhatsAppUrl(draft) \{\
  const digits = String(draft.vendor_phone || "").replace(/\\D/g, "");\
  const local = digits.length === 10 ? digits : digits.slice(-10);\
  if (!/^\\d\{10\}$/.test(local)) throw new Error("This vendor does not have a valid 10-digit WhatsApp number. Update the vendor details first.");\
  const message = buildAIOrderWhatsAppMessage(draft);\
  return "https://wa.me/91" + local + "?text=" + encodeURIComponent(message);\
\}\
\
function openAIDraftWhatsApp(id) \{\
  const draft = aiDraftCache.find(function(item) \{ return String(item.id) === String(id); \});\
  if (!draft) \{ alert("Draft details are not loaded. Refresh drafts and try again."); return; \}\
  try \{\
    const url = getVendorWhatsAppUrl(draft);\
    window.open(url, "_blank", "noopener,noreferrer");\
  \} catch (error) \{ alert(error.message || "Could not open vendor WhatsApp chat."); \}\
\}\
\
async function markAIDraftSent(id) \{\
  if (!confirm("Have you pressed Send in WhatsApp and delivered this order to the vendor?")) return;\
  try \{\
    await api("/api/admin/ai/drafts/" + encodeURIComponent(id) + "/mark-sent", \{method:"POST"\});\
    await loadAIDrafts();\
    alert("Order marked as sent.");\
  \} catch (error) \{ alert(error.message || "Could not update order status."); \}\
\}\
\
function reviewAIDraft(id) \{\
  const draft = aiDraftCache.find(function(item) \{ return String(item.id) === String(id); \});\
  if (!draft) \{ alert("This draft is not in the loaded inbox. Use Refresh drafts and try again."); return; \}\
  const items = draft.review_items || [];\
  let meta = \{\};\
  try \{ meta = JSON.parse(draft.notes || "\{\}"); \} catch (_) \{ meta = \{\}; \}\
  const finalMessage = buildAIOrderWhatsAppMessage(draft);\
  const itemRows = items.map(function(item) \{\
    return '<tr><td>' + escapeText(item.item_name) + '</td><td>' + escapeText(String(item.quantity)) + ' ' + escapeText(item.unit) + '</td><td>' + (item.rate == null ? 'Not specified' : '\uc0\u8377 ' + Number(item.rate).toFixed(2)) + '</td></tr>';\
  \}).join("") || '<tr><td colspan="3">No item details found.</td></tr>';\
  const content = el("aiDraftReviewContent");\
  const dialog = el("aiDraftReviewDialog");\
  if (!content || !dialog) \{ alert("The review window is missing. Reload the website."); return; \}\
  content.innerHTML =\
    '<div class="ai-review-grid">' +\
      '<div class="ai-review-field"><small>Selected vendor</small><strong>' + escapeText(draft.vendor_name || "") + '</strong></div>' +\
      '<div class="ai-review-field"><small>Vendor WhatsApp number</small><strong>' + escapeText(draft.vendor_phone || "Not available") + '</strong></div>' +\
      '<div class="ai-review-field"><small>Delivery date</small><strong>' + escapeText(meta.delivery_date || "Not provided \'97 omitted from message") + '</strong></div>' +\
      '<div class="ai-review-field"><small>Delivery time</small><strong>' + escapeText(meta.delivery_time || "Not provided \'97 omitted from message") + '</strong></div>' +\
    '</div>' +\
    '<h3>Your Order Message Preview</h3>' +\
    '<p class="muted">This preview uses your saved fixed format. Only vendor name, requested items/quantities and explicitly provided delivery date/time are filled in.</p>' +\
    '<textarea id="aiExactOrderMessage" rows="20" readonly style="width:100%;white-space:pre-wrap">' + escapeText(finalMessage) + '</textarea>' +\
    '<h3>Item and rate details</h3><div class="tablewrap"><table><thead><tr><th>Item</th><th>Quantity</th><th>Saved rate (reference only)</th></tr></thead><tbody>' + itemRows + '</tbody></table></div>' +\
    '<p class="muted">No rate is inserted into your message. Reviewing does not approve, create another PO or send WhatsApp.</p>';\
  dialog.classList.remove("hidden");\
  dialog.style.display = "flex";\
\}\
\
async function approveAIDraft(id) \{\
  const draft = aiDraftCache.find(function(item) \{ return String(item.id) === String(id); \});\
  if (!draft) \{ alert("Draft details are not loaded. Refresh drafts and try again."); return; \}\
  let whatsappUrl;\
  try \{ whatsappUrl = getVendorWhatsAppUrl(draft); \}\
  catch (error) \{ alert(error.message || "Vendor WhatsApp number is invalid."); return; \}\
  if (!confirm("Approve this draft, save the Purchase Order and open the selected vendor's WhatsApp chat with your exact order message? You will press Send in WhatsApp.")) return;\
\
  // Open a blank tab synchronously during the click so popup blockers do not\
  // block WhatsApp after the asynchronous PO-save request completes.\
  const whatsappWindow = window.open("about:blank", "_blank");\
  if (!whatsappWindow) \{\
    alert("Your browser blocked the WhatsApp tab. Allow pop-ups for this website, then click Approve & Create PO again. No PO was created.");\
    return;\
  \}\
  let poCreated = false;\
  try \{\
    const r = await api("/api/admin/ai/drafts/" + encodeURIComponent(id) + "/approve", \{method:"POST"\});\
    if (!r.success || !r.po_id) throw new Error(r.error || "Purchase Order could not be created.");\
    poCreated = true;\
    draft.po_number = r.po_number || "";\
    whatsappUrl = getVendorWhatsAppUrl(draft);\
    whatsappWindow.location.href = whatsappUrl;\
    let refreshWarning = "";\
    try \{ await loadAIDrafts(); await loadPurchaseOrderHistory(); \}\
    catch (_) \{ refreshWarning = " The PO is saved; refresh the page to update the lists."; \}\
    alert("PO " + r.po_number + " saved. The vendor's WhatsApp chat is open with your order message filled in. Check the message and press Send in WhatsApp." + refreshWarning);\
  \} catch (error) \{\
    if (!poCreated) \{ try \{ whatsappWindow.close(); \} catch (_) \{\} \}\
    alert(error.message || (poCreated ? "PO was saved, but the page needs refreshing." : "Approval failed."));\
  \}\
\}\
async function rejectAIDraft(id) \{\
  if(!confirm("Reject this purchase draft?")) return;\
  try \{\
    await api("/api/admin/ai/drafts/"+encodeURIComponent(id)+"/reject",\{method:"POST"\});\
    await loadAIDrafts();\
    alert("Purchase draft rejected.");\
  \} catch(error) \{ alert(error.message || "Could not reject this draft."); \}\
\}\
\
\
// AI Purchasing controls use delegated click handlers. This avoids broken inline\
// onclick attributes when database IDs are inserted into quoted HTML attributes.\
(function bindAIPurchasingControls() \{\
  const alertsBody = el("aiAlertsBody");\
  if (alertsBody) \{\
    alertsBody.addEventListener("click", function(event) \{\
      const button = event.target.closest("button[data-ai-alert-action]");\
      if (!button) return;\
      if (button.dataset.aiAlertAction === "acknowledge") \{\
        acknowledgeAIAlert(button.dataset.alertId, button);\
      \}\
    \});\
  \}\
\
  const draftsBody = el("aiDraftsBody");\
  if (draftsBody) \{\
    draftsBody.addEventListener("click", function(event) \{\
      const button = event.target.closest("button[data-ai-draft-action]");\
      if (!button) return;\
      const id = button.dataset.draftId;\
      const action = button.dataset.aiDraftAction;\
      if (action === "review") reviewAIDraft(id);\
      else if (action === "approve") approveAIDraft(id);\
      else if (action === "reject") rejectAIDraft(id);\
      else if (action === "open-whatsapp") openAIDraftWhatsApp(id);\
      else if (action === "mark-sent") markAIDraftSent(id);\
    \});\
  \}\
\
  const rulesBody = el("aiRulesBody");\
  if (rulesBody) \{\
    rulesBody.addEventListener("click", function(event) \{\
      const button = event.target.closest("button[data-ai-rule-save]");\
      if (!button) return;\
      saveAIRule(button.dataset.aiRuleSave).catch(function(error) \{\
        alert(error.message || "Could not save the purchasing rule.");\
      \});\
    \});\
  \}\
\
  const reviewDialog = el("aiDraftReviewDialog");\
  if (reviewDialog) \{\
    reviewDialog.addEventListener("click", function(event) \{\
      if (event.target === reviewDialog) closeAIDraftReview();\
    \});\
  \}\
\})();\
\
// Purchase Order History Open buttons call openPOForReceiving directly.\
\
\
\
async function runPortalRefresh(action, button) \{\
  if (button && button.disabled) return;\
  const oldText = button ? button.textContent : "Refresh";\
  if (button) \{ button.disabled = true; button.textContent = "Refreshing..."; \}\
  try \{\
    if (action === "dashboard") \{\
      await refreshDashboardSnapshot();\
    \} else if (action === "rates" || action === "products") \{\
      await loadRateComparison(true);\
    \} else if (action === "ai") \{\
      await loadAIPurchasing(true);\
    \} else if (action === "drafts") \{\
      await loadAIDrafts(true);\
    \} else if (action === "history") \{\
      await loadPurchaseOrderHistory();\
    \} else \{\
      throw new Error("Unknown refresh action: " + action);\
    \}\
    if (button) button.textContent = "Updated";\
  \} catch (error) \{\
    console.error("Refresh failed:", action, error);\
    alert(error.message || "Unable to refresh. Please try again.");\
  \} finally \{\
    if (button) \{\
      button.disabled = false;\
      window.setTimeout(function() \{ button.textContent = oldText; \}, 1000);\
    \}\
  \}\
\}\
\
function showTab(name, options = \{\}) \{\
  const adminOnlyTabs = ["aiPurchasing", "rates", "placeOrder", "purchaseOrders"];\
  if (adminOnlyTabs.includes(name) && currentUser?.role !== "admin") return;\
\
  const tabs = ["dashboard", "aiPurchasing", "rates", "team", "placeOrder", "purchaseOrders"];\
  tabs.forEach(function(tab) \{\
    const section = el(tab + "Tab");\
    if (section) section.classList.toggle("hidden", tab !== name);\
  \});\
\
  document.querySelectorAll("[data-main-tab]").forEach(function(button) \{\
    button.classList.toggle("active", button.dataset.mainTab === name);\
  \});\
\
  if (name === "rates") \{\
    loadRateComparison().catch(function(error) \{\
      console.error("Rate Comparison could not be loaded:", error);\
    \});\
  \}\
\
  if (name === "aiPurchasing") \{\
    loadAIPurchasing().catch(function(error) \{\
      console.error("AI Purchasing could not be loaded:", error);\
    \});\
  \}\
\
  if (name === "placeOrder") \{\
    loadVendors().catch(function(error) \{\
      console.error("Vendor list could not be loaded:", error);\
      const body = el("vendorsBody");\
      if (body) body.innerHTML = '<tr><td colspan="3">Could not load vendors. Please refresh the page and try again.</td></tr>';\
    \});\
  \}\
\
  if (name === "purchaseOrders" && !options.skipPurchaseOrderRefresh) \{\
    showOrderSubTab("history").catch(function(error) \{\
      console.error("Purchase Order History could not be loaded:", error);\
      const body = el("purchaseOrdersBody");\
      if (body) body.innerHTML = '<tr><td colspan="7">' + escapeText(error.message || "Could not load Purchase Order History.") + '</td></tr>';\
    \});\
  \}\
\}\
\
\
async function start() \{\
  const loginPanel = el("loginPanel");\
  const appPanel = el("appPanel");\
  const profileWrap = el("profileWrap");\
  const recoveryPanel = el("sessionRecoveryPanel");\
\
  if (loginPanel) loginPanel.classList.add("hidden");\
  if (appPanel) appPanel.classList.add("hidden");\
  if (profileWrap) profileWrap.classList.add("hidden");\
  if (recoveryPanel) recoveryPanel.classList.add("hidden");\
\
  try \{\
    const data = await api("/api/auth/me");\
    if (!data.user || data.user.status !== "active") \{\
      currentUser = null;\
      if (loginPanel) loginPanel.classList.remove("hidden");\
      return;\
    \}\
\
    currentUser = data.user;\
    try \{\
      await loadApp();\
    \} catch (loadError) \{\
      console.error("App data could not be loaded; saved session is retained:", loadError);\
      if (loginPanel) loginPanel.classList.add("hidden");\
      if (appPanel) appPanel.classList.add("hidden");\
      if (profileWrap) profileWrap.classList.add("hidden");\
      if (recoveryPanel) recoveryPanel.classList.remove("hidden");\
    \}\
  \} catch (error) \{\
    console.error("Session verification temporarily failed:", error);\
    // A network/server error is not proof that the session expired.\
    // Keep the login form hidden and let the user retry session verification.\
    if (loginPanel) loginPanel.classList.add("hidden");\
    if (appPanel) appPanel.classList.add("hidden");\
    if (profileWrap) profileWrap.classList.add("hidden");\
    if (recoveryPanel) recoveryPanel.classList.remove("hidden");\
  \} finally \{\
    document.body.classList.remove("auth-checking");\
  \}\
\}\
\
start();\
\
</script>\
\
</body>\
\
</html>`;\
\
 \
\
export default \{\
\
  async scheduled(event, env, ctx) \{\
    ctx.waitUntil(runInventorySafetyCheck(env));\
  \},\
\
  async fetch(request, env) \{\
\
    try \{\
\
      if (!env.DB) return json(\{ error: "D1 binding DB missing." \}, 500);\
\
      if (!env.ADMIN_EMAIL) return json(\{ error: "ADMIN_EMAIL missing." \}, 500);\
\
      if (!env.SESSION_SECRET || String(env.SESSION_SECRET).length < 32) \{\
\
        return json(\{ error: "SESSION_SECRET must be at least 32 characters." \}, 500);\
\
      \}\
\
 \
\
      const url = new URL(request.url);\
\
 \
\
      if (url.pathname.startsWith("/api/")) \{\
\
        return await api(request, env);\
\
      \}\
\
 \
\
      if (request.method !== "GET" && request.method !== "HEAD") \{\
\
        return new Response("Method not allowed", \{ status: 405 \});\
\
      \}\
\
 \
\
      return html(APP);\
\
    \} catch (error) \{\
\
      console.error("Worker error:", error);\
\
      return json(\{ error: "Server error. Check Worker logs." \}, 500);\
\
    \}\
\
  \}\
\
\};\
}