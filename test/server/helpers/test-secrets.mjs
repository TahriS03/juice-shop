/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// Tests get throwaway secrets generated per run, so no real key is ever needed or committed.
import crypto from 'node:crypto'

if (!process.env.JWT_PRIVATE_KEY && !process.env.JWT_PRIVATE_KEY_FILE) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' }
  })
  process.env.JWT_PRIVATE_KEY = Buffer.from(privateKey).toString('base64')
  process.env.JWT_PUBLIC_KEY = Buffer.from(publicKey).toString('base64')
}
if (!process.env.HMAC_KEY && !process.env.HMAC_KEY_FILE) {
  process.env.HMAC_KEY = crypto.randomBytes(32).toString('hex')
}
