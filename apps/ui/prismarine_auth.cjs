'use strict'

// This helper is embedded into the Rust UI binary and executed through a
// short-lived Node.js child process. Stdout is reserved for newline-delimited
// JSON IPC; Prismarine's informational console output is deliberately silenced
// so credentials cannot accidentally appear in terminal logs.
console.log = () => {}
console.info = () => {}
console.warn = () => {}
console.debug = () => {}

const { Authflow, Titles } = require('prismarine-auth')

const REALMS_RELYING_PARTY = 'https://pocket.realms.minecraft.net/'
const MAX_ERROR_LENGTH = 2048

function emit (message) {
  process.stdout.write(`${JSON.stringify(message)}\n`)
}

function safeErrorMessage (error) {
  const raw = error instanceof Error ? error.message : String(error)
  return raw
    .replace(/\b(?:MCToken|Bearer)\s+[^\s"']+/gi, '<redacted>')
    .replace(/XBL3\.0\s+x=[^;\s]+;[^\s"']+/gi, '<redacted>')
    .replace(/((?:access_token|refresh_token|authorization|token)\s*[=:]\s*["']?)[^,"'\s}]+/gi, '$1<redacted>')
    .replace(/\beyJ[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+){1,2}\b/g, '<redacted>')
    .slice(0, MAX_ERROR_LENGTH)
}

async function main () {
  const cacheDirectory = process.env.RUST_NETHERNET_AUTH_CACHE_DIR
  const version = process.env.RUST_NETHERNET_BEDROCK_VERSION
  if (!cacheDirectory) throw new Error('authentication cache directory is not configured')
  if (!version) throw new Error('Minecraft Bedrock version is not configured')

  const flow = new Authflow(
    'rust-nethernet-ui',
    cacheDirectory,
    {
      authTitle: Titles.MinecraftNintendoSwitch,
      deviceType: 'Nintendo',
      flow: 'live'
    },
    response => {
      emit({
        type: 'device_code',
        userCode: response.user_code,
        verificationUri: response.verification_uri,
        message: response.message,
        expiresIn: response.expires_in,
        interval: response.interval
      })
    }
  )

  // Run these sequentially because both operations share Prismarine's token
  // managers and on-disk cache.
  const xbox = await flow.getXboxToken(REALMS_RELYING_PARTY)
  const services = await flow.getMinecraftBedrockServicesToken({ version })
  emit({
    type: 'authenticated',
    userHash: xbox.userHash,
    xstsToken: xbox.XSTSToken,
    xstsExpiresOn: xbox.expiresOn,
    minecraftServicesToken: services.mcToken,
    minecraftServicesValidUntil: services.validUntil
  })
}

main().catch(error => {
  emit({ type: 'error', message: safeErrorMessage(error) })
  process.exitCode = 1
})
