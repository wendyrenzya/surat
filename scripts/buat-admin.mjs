// Membuat admin.sql berisi akun admin pertama.
// Pakai: ADMIN_PASSWORD=... npm run admin -- kamu@domainmu.com
import { pbkdf2Sync, randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'

const email = (process.argv[2] || '').trim().toLowerCase()
const password = process.env.ADMIN_PASSWORD || ''
if (!/^[^\s@']+@[^\s@']+\.[^\s@']+$/.test(email) || password.length < 8) {
  console.error('Pakai: ADMIN_PASSWORD=<min 8 karakter> npm run admin -- kamu@domainmu.com')
  process.exit(1)
}
const salt = randomBytes(16)
const hash = pbkdf2Sync(password, salt, 100000, 32, 'sha256')
writeFileSync('admin.sql', `INSERT INTO users (email, password_hash, salt, is_admin, created_at) VALUES ('${email}', '${hash.toString('hex')}', '${salt.toString('hex')}', 1, ${Date.now()});\n`)
console.log('admin.sql dibuat')
