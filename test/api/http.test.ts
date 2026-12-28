/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('HTTP', () => {
  void it('response must allow an explicitly configured CORS origin', async () => {
    const res = await request(app).get('/').set('Origin', 'http://127.0.0.1:3000')
    assert.equal(res.status, 200)
    assert.equal(res.headers['access-control-allow-origin'], 'http://127.0.0.1:3000')
  })

  void it('response must reject an unconfigured CORS origin', async () => {
    const res = await request(app).get('/').set('Origin', 'https://untrusted.example')
    assert.equal(res.status, 200)
    assert.equal(res.headers['access-control-allow-origin'], undefined)
  })

  void it('response must contain sameorigin frameguard header', async () => {
    const res = await request(app).get('/')
    assert.equal(res.status, 200)
    assert.equal(res.headers['x-frame-options'], 'SAMEORIGIN')
  })

  void it('response must contain nosniff header', async () => {
    const res = await request(app).get('/')
    assert.equal(res.status, 200)
    assert.equal(res.headers['x-content-type-options'], 'nosniff')
  })

  void it('response must contain a strict transport security header', async () => {
    const res = await request(app).get('/')
    assert.equal(res.status, 200)
    assert.ok(res.headers['strict-transport-security']?.includes('max-age=31536000'))
  })

  void it('response must contain a content security policy', async () => {
    const res = await request(app).get('/')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-security-policy']?.includes("default-src 'self'"))
  })

  void it('response must contain permissions policy header restricting payment to same origin', async () => {
    const res = await request(app).get('/')
    assert.equal(res.status, 200)
    assert.equal(res.headers['permissions-policy'], 'payment=(self)')
    assert.equal(res.headers['feature-policy'], undefined)
  })

  void it('response must not contain recruiting header', async () => {
    const res = await request(app).get('/')
    assert.equal(res.status, 200)
    assert.equal(res.headers['x-recruiting'], config.get('application.securityTxt.hiring'))
  })

  void it('response must not contain XSS protection header', async () => {
    const res = await request(app).get('/')
    assert.equal(res.status, 200)
    assert.equal(res.headers['x-xss-protection'], undefined)
  })

  void it('unexpected path under known sub-path caught by generic error handler', async () => {
    const res = await request(app).get('/rest/x')
    assert.equal(res.status, 500)
    assert.ok(res.text.includes('<title>Error: Unexpected path: /rest/x</title>'))
  })
})
