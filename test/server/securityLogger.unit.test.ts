/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import express from 'express'
import request from 'supertest'
import { logSecurityEvents, pseudonymize, sanitizeForLog } from '../../lib/securityLogger'

function createApp () {
  const entries: any[] = []
  const app = express()
  app.use(logSecurityEvents({ log: (entry: any) => { entries.push(entry) } } as any))
  app.use(express.json())
  app.post('/rest/user/login', (req, res) => {
    if (req.body.password === 'correct') res.json({ authentication: { token: 'secret-token' } })
    else if (req.body.password === 'needs2fa') res.status(401).json({ status: 'totp_token_required' })
    else res.status(401).send('Invalid email or password.')
  })
  app.get('/rest/user/change-password', (req, res) => { res.status(401).send() })
  app.put('/api/Products/:id', (req, res) => { res.json({}) })
  app.get('/rest/products/search', (req, res) => { res.json({}) })
  return { app, entries }
}

void describe('securityLogger', () => {
  void it('logs failed login without password or plain email', async () => {
    const { app, entries } = createApp()
    await request(app).post('/rest/user/login').send({ email: 'jim@juice-sh.op', password: 'hunter2' })
    assert.equal(entries.length, 1)
    assert.equal(entries[0].event, 'login_failure')
    assert.equal(entries[0].level, 'warn')
    assert.equal(entries[0].account_hash, pseudonymize('JIM@juice-sh.op'))
    assert.doesNotMatch(JSON.stringify(entries), /hunter2|jim@/)
  })

  void it('logs successful login without token', async () => {
    const { app, entries } = createApp()
    await request(app).post('/rest/user/login').send({ email: 'jim@juice-sh.op', password: 'correct' })
    assert.equal(entries[0].event, 'login_success')
    assert.doesNotMatch(JSON.stringify(entries), /secret-token|correct/)
  })

  void it('does not count a pending second factor as failed login', async () => {
    const { app, entries } = createApp()
    await request(app).post('/rest/user/login').send({ email: 'jim@juice-sh.op', password: 'needs2fa' })
    assert.equal(entries.length, 0)
  })

  void it('logs access denial without the query string', async () => {
    const { app, entries } = createApp()
    await request(app).get('/rest/user/change-password?current=old&new=hunter2')
    assert.equal(entries[0].event, 'access_denied')
    assert.equal(entries[0].path, '/rest/user/change-password')
    assert.doesNotMatch(JSON.stringify(entries), /hunter2/)
  })

  void it('logs admin actions but no regular requests', async () => {
    const { app, entries } = createApp()
    await request(app).get('/rest/products/search?q=apple')
    await request(app).put('/api/Products/1').send({})
    assert.deepEqual(entries.map(({ event }) => event), ['admin_action'])
  })

  void it('replaces characters that would allow log forging', () => {
    assert.equal(sanitizeForLog('a\r\nb\u2028c\u001b[31md'), 'a__b_c_[31md')
    assert.equal(sanitizeForLog('x'.repeat(500)).length, 200)
  })
})
