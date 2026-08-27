'use strict'

const assert = require('node:assert/strict')
const path = require('node:path')
const { spawn } = require('node:child_process')
const test = require('node:test')

const helperPath = path.join(__dirname, 'prismarine_auth.cjs')

test('helper emits bounded device-code and credential IPC messages', async () => {
  const stubScript = `
    const Module = require('node:module')
    const originalLoad = Module._load
    Module._load = function (request, parent, isMain) {
      if (request !== 'prismarine-auth') return originalLoad(request, parent, isMain)
      class Authflow {
        constructor (username, cache, options, callback) {
          if (username !== 'rust-nethernet-ui') throw new Error('unexpected username')
          if (options.flow !== 'live') throw new Error('unexpected flow')
          callback({
            user_code: 'ABCD-EFGH',
            verification_uri: 'https://microsoft.com/link',
            message: 'Sign in',
            expires_in: 900,
            interval: 5
          })
        }
        async getXboxToken (relyingParty) {
          if (relyingParty !== 'https://pocket.realms.minecraft.net/') {
            throw new Error('unexpected relying party')
          }
          return {
            userHash: 'fake-user-hash',
            XSTSToken: 'fake-xsts-token',
            expiresOn: new Date(Date.now() + 3600000).toISOString()
          }
        }
        async getMinecraftBedrockServicesToken ({ version }) {
          if (version !== '1.26.44') throw new Error('unexpected version')
          return {
            mcToken: 'MCToken fake-services-token',
            validUntil: new Date(Date.now() + 3600000).toISOString()
          }
        }
      }
      return {
        Authflow,
        Titles: { MinecraftNintendoSwitch: 'fake-title-id' }
      }
    }
    require(${JSON.stringify(helperPath)})
  `
  const child = spawn(process.execPath, ['-e', stubScript], {
    env: {
      ...process.env,
      RUST_NETHERNET_AUTH_CACHE_DIR: path.join(__dirname, '.fake-cache'),
      RUST_NETHERNET_BEDROCK_VERSION: '1.26.44'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  })
  let stdout = ''
  let stderr = ''
  child.stdout.setEncoding('utf8')
  child.stderr.setEncoding('utf8')
  child.stdout.on('data', chunk => { stdout += chunk })
  child.stderr.on('data', chunk => { stderr += chunk })
  const exitCode = await new Promise((resolve, reject) => {
    child.once('error', reject)
    child.once('close', resolve)
  })

  assert.equal(exitCode, 0)
  assert.equal(stderr, '')
  const messages = stdout.trim().split('\n').map(line => JSON.parse(line))
  assert.equal(messages.length, 2)
  assert.equal(messages[0].type, 'device_code')
  assert.equal(messages[0].userCode, 'ABCD-EFGH')
  assert.equal(messages[1].type, 'authenticated')
  assert.equal(messages[1].userHash, 'fake-user-hash')
  assert.equal(messages[1].minecraftServicesToken, 'MCToken fake-services-token')
})
