/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'
import * as winston from 'winston'
import * as security from './insecurity'

type SecurityEvent = 'login_success' | 'login_failure' | 'access_denied' | 'admin_action'

const MAX_FIELD_LENGTH = 200

// Failed attempts on these endpoints count as failed authentication, everything else with 401/403 as access denied
const loginPaths = ['/rest/user/login', '/rest/2fa/verify', '/rest/passkey/login-verify']

const adminActions: Array<{ methods: string[], path: RegExp }> = [
  { methods: ['GET'], path: /^\/api\/users(\/\d+)?$/ },
  { methods: ['GET'], path: /^\/rest\/user\/authentication-details$/ },
  { methods: ['DELETE'], path: /^\/api\/feedbacks\/\d+$/ },
  { methods: ['POST'], path: /^\/api\/products$/ },
  { methods: ['PUT', 'PATCH', 'DELETE'], path: /^\/api\/products\/\d+$/ },
  { methods: ['PUT', 'PATCH'], path: /^\/api\/quantitys\/\d+$/ },
  { methods: ['GET'], path: /^\/rest\/order-history\/orders$/ },
  { methods: ['PUT'], path: /^\/rest\/order-history\/[^/]+\/delivery-status$/ }
]

// One event has to stay one line: replaces control characters and Unicode line separators, which would allow log forging
export const sanitizeForLog = (value: unknown): string =>
  String(value ?? '').replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, '_').substring(0, MAX_FIELD_LENGTH)

// Users sometimes type their password into the email field, so the value itself is never logged
export const pseudonymize = (email: unknown): string | undefined => {
  if (typeof email !== 'string' || email === '') return undefined
  return crypto.createHash('sha256').update(email.trim().toLowerCase()).digest('hex').substring(0, 16)
}

const securityLogger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(winston.format.timestamp(), winston.format.json()),
  transports: [
    process.env.SECURITY_LOG_FILE
      ? new winston.transports.File({ filename: process.env.SECURITY_LOG_FILE, maxsize: 10 * 1024 * 1024, maxFiles: 5 })
      : new winston.transports.Console({ silent: process.env.NODE_ENV === 'test' })
  ]
})

// The query string can contain passwords and tokens (e.g. /rest/user/change-password), so only the path is used
const pathOf = (req: Request) => {
  const path = req.originalUrl.split('?')[0].replace(/\/+/g, '/')
  return path.length > 1 ? path.replace(/\/$/, '') : path
}

export function classify (req: Request, res: Response): SecurityEvent | undefined {
  const path = pathOf(req).toLowerCase()
  if (req.method === 'POST' && loginPaths.includes(path)) {
    if (res.statusCode === 200) return 'login_success'
    // A correct password for a 2FA account is answered with 401 and a JSON body, a wrong one with plain text
    const needsSecondFactor = path === '/rest/user/login' && String(res.getHeader('content-type')).includes('application/json')
    if (res.statusCode >= 400 && res.statusCode < 500 && !needsSecondFactor) return 'login_failure'
    return undefined
  }
  if (res.statusCode === 401 || res.statusCode === 403) return 'access_denied'
  if (res.statusCode < 400 && adminActions.some((action) => action.methods.includes(req.method) && action.path.test(path))) return 'admin_action'
  return undefined
}

export function logSecurityEvents (logger: Pick<winston.Logger, 'log'> = securityLogger) {
  return (req: Request, res: Response, next: NextFunction) => {
    res.on('finish', () => {
      const event = classify(req, res)
      if (event === undefined) return
      const actor = security.authenticatedUsers.from(req)?.data
      logger.log({
        level: event === 'login_failure' || event === 'access_denied' ? 'warn' : 'info',
        message: event,
        log_type: 'security',
        event,
        method: req.method,
        path: sanitizeForLog(pathOf(req)),
        status: res.statusCode,
        // "trust proxy" is enabled, so client_ip can be spoofed with X-Forwarded-For while peer_ip can not
        client_ip: sanitizeForLog(req.ip),
        peer_ip: sanitizeForLog(req.socket.remoteAddress),
        user_agent: sanitizeForLog(req.headers['user-agent']),
        user_id: actor?.id,
        role: actor?.role === undefined ? undefined : sanitizeForLog(actor.role),
        account_hash: event.startsWith('login_') ? pseudonymize(req.body?.email) : undefined
      })
    })
    next()
  }
}
