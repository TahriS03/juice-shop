/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import jws from 'jws'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import * as security from '../../lib/insecurity'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

const forgedPayload = { data: { id: 1, email: 'admin@juice-sh.op', role: 'admin' }, iat: Math.round(Date.now() / 1000) }
const base64url = (obj: object) => Buffer.from(JSON.stringify(obj)).toString('base64url')

// "alg": "none" with an empty signature
const unsignedToken = `${base64url({ typ: 'JWT', alg: 'none' })}.${base64url(forgedPayload)}.`
// "alg": "HS256" using the (public!) RSA public key as the HMAC secret: classic algorithm confusion
const hs256Token = jws.sign({ header: { typ: 'JWT', alg: 'HS256' }, payload: forgedPayload, secret: security.publicKey })

void describe('JWT algorithm restriction', () => {
  void it('forged tokens are genuinely accepted by the unrestricted jws library (so the tests below are meaningful)', () => {
    // jws 0.2.6 takes (token, key); the installed @types/jws describe a newer 3-argument version
    const jwsVerify = jws.verify as unknown as (token: string, key: string) => boolean
    assert.equal(jwsVerify(unsignedToken, security.publicKey), true)
    assert.equal(jwsVerify(hs256Token, security.publicKey), true)
  })

  void it('a normal RS256 login still works on /rest/user/whoami and on a protected route', async () => {
    const { token } = await login(app, { email: 'bjoern.kimminich@gmail.com', password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' })

    const whoami = await request(app).get('/rest/user/whoami').set({ Cookie: `token=${token}` })
    assert.equal(whoami.status, 200)
    assert.equal(whoami.body.user.email, 'bjoern.kimminich@gmail.com')

    const protectedRoute = await request(app).get('/rest/user/authentication-details').set({ Authorization: `Bearer ${token}` })
    assert.equal(protectedRoute.status, 200)
  })

  for (const [name, token] of [['unsigned ("alg": "none")', unsignedToken], ['HS256 signed with the public key', hs256Token]]) {
    void it(`${name} token gets no user from /rest/user/whoami`, async () => {
      const res = await request(app).get('/rest/user/whoami').set({ Cookie: `token=${token}`, Authorization: `Bearer ${token}` })
      assert.equal(res.status, 200) // whoami never answers 401, it reports "nobody" instead
      assert.deepEqual(res.body.user, {})
    })

    void it(`${name} token gets 401 on a protected route`, async () => {
      const res = await request(app).get('/rest/user/authentication-details').set({ Authorization: `Bearer ${token}` })
      assert.equal(res.status, 401)
    })

    void it(`${name} token is rejected by security.verify()`, () => {
      assert.equal(security.verify(token), false)
    })
  }
})

void describe('JWT expiry', () => {
  void it('a genuine RS256 token issued more than 6 hours ago gets no user from /rest/user/whoami and 401 on a protected route', async (t) => {
    const realNow = Date.now()
    const clock = t.mock.method(Date, 'now', () => realNow - 7 * 60 * 60 * 1000)
    const expiredToken = security.authorize({ data: { id: 1, email: 'admin@juice-sh.op' } })
    clock.mock.restore()

    const whoami = await request(app).get('/rest/user/whoami').set({ Cookie: `token=${expiredToken}` })
    assert.equal(whoami.status, 200)
    assert.deepEqual(whoami.body.user, {})

    const protectedRoute = await request(app).get('/rest/user/authentication-details').set({ Authorization: `Bearer ${expiredToken}` })
    assert.equal(protectedRoute.status, 401)
  })
})
