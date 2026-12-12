/**
 * 语音输入 · 宿主 speechToText 转交层
 *
 * ## 为什么是「转交」而不是「自己识别」
 *
 * 官方 DSH 宿主已经装了语音识别（`sensevoice-local` 本机 / `deepseek-asr` 云端），
 * 插件只要把音频递过去就行 —— 用户登录了 DeepSeek 就能用语音，不需要在手机上填任何 key。
 *
 * 宿主没装语音包是**正常状态**（不是错误）：能力表回 `available:false`，
 * App 据此不显示麦克风，而不是弹一个红色报错。
 *
 * ## 取服务的方式（照原版 `lib/mobile/voice/providers/host.js`）
 *
 * 1. `ctx.get('speechToText')`
 * 2. `ctx.root.get('speechToText')`（本插件没声明 inject，只能从根上取）
 * 3. 直接读 `ctx.speechToText`（老宿主 / 测试）
 *
 * 宿主回包形状收敛：`{text}` / `{result:{text}}` / 字符串三种都认。
 */

/**
 * 从插件 ctx 取宿主语音服务。
 *
 * 取不到返回 null —— 调用方按「宿主没装语音包」处理，不抛错。
 *
 * @param {object} ctx 插件上下文
 */
function hostSpeechService(ctx) {
  if (!ctx) return null
  try {
    if (typeof ctx.get === 'function') {
      const service = ctx.get('speechToText')
      if (service) return service
    }
  } catch {
    /* 服务不存在时 ctx.get 会抛，按没有处理 */
  }
  try {
    const root = ctx.root
    if (root && typeof root.get === 'function') {
      const service = root.get('speechToText')
      if (service) return service
    }
  } catch {
    /* 取不到就是没有 */
  }
  try {
    const direct = ctx.speechToText
    return direct && typeof direct === 'object' ? direct : null
  } catch {
    return null
  }
}

/** 宿主回的 provider id（新宿主是 `{info:{id}}`，旧宿主是 `{id}`，认不出来给空串） */
function providerIdOf(provider) {
  if (!provider || typeof provider !== 'object') return ''
  if (typeof provider.id === 'string' && provider.id) return provider.id
  const info = provider.info
  return info && typeof info.id === 'string' ? info.id : ''
}

/**
 * 宿主回包收敛成 `{ text, lang? }`。
 *
 * 空文本不算成功 —— 让上层拿到明确的失败，而不是「识别成功但没字」。
 */
function normalizeHostResult(result) {
  const raw = result && typeof result === 'object' ? result : {}
  const text =
    typeof result === 'string'
      ? result
      : typeof raw.text === 'string'
        ? raw.text
        : raw.result && typeof raw.result.text === 'string'
          ? raw.result.text
          : ''
  const lang =
    typeof raw.lang === 'string' && raw.lang
      ? raw.lang
      : raw.result && typeof raw.result.lang === 'string' && raw.result.lang
        ? raw.result.lang
        : ''
  return { text, lang }
}

/**
 * 造语音 API。
 *
 * @param {object} ctx 插件上下文
 * @param {(msg: string, ...rest: any[]) => void} [log]
 * @returns {{ capabilities: () => Promise<object>, transcribe: (input: object) => Promise<object> }}
 */
export function createVoiceApi(ctx, log = () => {}) {
  const service = hostSpeechService(ctx)
  const available =
    Boolean(service) &&
    (typeof service.transcribe === 'function' || typeof service.resolve === 'function')

  // 宿主自动选中的 provider：懒解析、失败就缓存「没有」（进程级对象，不会中途换）
  let resolved = null
  let resolveFailed = false

  async function resolveProvider() {
    if (!available) return null
    if (resolved || resolveFailed) return resolved
    try {
      const picked = typeof service.resolve === 'function' ? await service.resolve({}) : service
      // 0.2.x 的注册表 resolve() 返回 { provider, audio, language }，旧宿主直接返回 provider
      const provider = picked && typeof picked === 'object' && picked.provider ? picked.provider : picked
      if (!provider) {
        resolveFailed = true
        return null
      }
      resolved = provider
      return resolved
    } catch (error) {
      resolveFailed = true
      log('语音：宿主 speechToText.resolve() 失败', error && error.message ? error.message : error)
      return null
    }
  }

  function fail(code, message) {
    return { ok: false, error: { code, message } }
  }

  return {
    /**
     * 能力表。
     *
     * **不可用时也是 ok:true** —— 只是 available:false，UI 据此隐藏麦克风。
     */
    async capabilities() {
      if (!available) {
        return { ok: true, available: false, provider: '', batch: false, stream: false }
      }
      const provider = await resolveProvider()
      return {
        ok: true,
        available: true,
        provider: providerIdOf(provider),
        batch: true,
        stream: false,
      }
    },

    /**
     * 整段识别。`audio` 是 WAV Buffer。
     *
     * 返回 `{ ok:true, text, lang }` 或 `{ ok:false, error:{ code, message } }`，**不抛**。
     */
    async transcribe({ audio, lang = 'auto' } = {}) {
      if (!available) {
        return fail('voice-provider-unavailable', '宿主没有安装语音识别')
      }
      if (!Buffer.isBuffer(audio) || audio.length === 0) {
        return fail('empty-audio', '没有收到音频数据')
      }

      const signal = new AbortController().signal
      const resultLang = typeof lang === 'string' ? lang : 'auto'

      try {
        const provider = await resolveProvider()
        if (!provider) {
          return fail('voice-provider-unavailable', '宿主语音识别的 provider 不可用')
        }

        // 0.2.x：先 resolve({ audio }) 拿 spec，再 transcribe(spec, signal)
        if (typeof service.resolve === 'function' && typeof service.transcribe === 'function') {
          try {
            const spec = await service.resolve({ audio })
            if (spec && spec.provider) {
              const result = await service.transcribe(spec, signal)
              const normalized = normalizeHostResult(result)
              if (normalized.text) {
                return {
                  ok: true,
                  text: normalized.text,
                  lang: normalized.lang || resultLang,
                }
              }
            }
          } catch (error) {
            // 注册表这条路失败就退回 provider 直接调用，不在这里报错
            log('语音：宿主注册表识别失败，改用 provider 调用', error && error.message ? error.message : error)
          }
        }

        // 旧宿主：provider.transcribe(audio, { signal })
        const target = provider && typeof provider.transcribe === 'function' ? provider : service
        if (!target || typeof target.transcribe !== 'function') {
          return fail('voice-provider-unavailable', '宿主语音识别的 provider 不可用')
        }
        const result = await target.transcribe(audio, { signal })
        const normalized = normalizeHostResult(result)
        if (!normalized.text) {
          return fail('voice-failed', '宿主语音识别没有返回文本')
        }
        return { ok: true, text: normalized.text, lang: normalized.lang || resultLang }
      } catch (error) {
        return fail(
          (error && error.code) || 'voice-failed',
          String((error && error.message) || error || '语音识别失败'),
        )
      }
    },
  }
}
