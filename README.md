# Surge Rules

Self-hosted, sanitized Surge `RULE-SET` lists with automated weekly upstream sync ([sync.py](sync.py)).
Every domain category is cleanly isolated with a single declarative source of truth and automatic cross-list conflict exclusion—no third-party URLs or separate patch lists required.

## Rule Sets (`rules/`)

### Ads & DoH
- `Ads.list` — AWAvenue Ads minus WeChat false positives + Chrome DoH block (`chrome.cloudflare-dns.com`) + dead telemetry/blackhole domains (`*.d.meituan.net` dead endpoints, `noresponse.audiences.me`, `status-ipv6.jpush.cn`, `jddebug.com`, `tiorb.com`)

### AI (`rules/ai/`)
- `ai/OpenAI.list` — OpenAI / ChatGPT / Sora (cleaned of shared SaaS/CDN domains)
- `ai/Claude.list` — Anthropic / Claude
- `ai/Gemini.list` — Google Gemini / AI Studio / NotebookLM / DeepMind / Antigravity (`cloudcode-pa`)
- `ai/Muse.list` — Muse AI & Meta AI
- `ai/AI-Common.list` — Microsoft Copilot (pure) & common overseas AI (Perplexity, Cursor, Poe, OpenRouter, Groq, xAI)

### Social & Streaming
- `Telegram.list` — Telegram
- `Twitter.list` — Twitter / X
- `Social.list` — Facebook + Instagram + Discord + Reddit combined
- `YouTube.list` — YouTube
- `Netflix.list` — Netflix
- `Disney.list` — Disney+
- `GlobalMedia.list` — Overseas streaming media
- `ChinaMedia.list` — BiliBili + ChinaMedia combined

### Rex Player (`rules/rex/`)
- `rex/Rex-Direct.list` — Fast domestic video CDNs (`czzyplay.com`, `jimxtc.com`) & direct-friendly anime sites (`7sefun.top`, `no3acg.com`)
- `rex/Rex-Proxy.list` — CF/overseas VOD APIs (`changzhang.tv`, `apibdzy.com`, `1080zyku.com`, `jyzyapi.com`, `bfzyapi.com`, `ffzyapi.com`, `mdzyapi.com`) + Rex playback modules & CDNs + `workers.dev`/`wsrv.nl`

### Japanese Studios & Metadata Scrapers
- `JAV.list` — Japanese AV studios (IdeaPocket, S1, Moodyz, Prestige, SOD, FALENO, DAS, Honnaka, Premium, etc.), JP-geolocked platforms (DMM/FANZA, MGStage, DUGA, FC2), and metadata scrapers (JavBus, JavDB, JavLibrary, ThePornDB) — **recommended policy: `🇯🇵 日本节点`**

### Private Trackers (`rules/pt/`)
- `pt/PT-Proxy.list` — Cloudflare-protected PT sites (`ourbits.club`, `chdbits.xyz`, `hdfans.org`, `hdsky.me`, `totheglory.im`, `pterclub.com/net`) — **must be placed before `PT-Direct.list`**
- `pt/PT-Direct.list` — Direct-friendly PT sites (`PrivateTracker.list` minus `PT-Proxy` + `pttime.org`/`audiences.me`/`rainbowisland.co` + `tracker`/`announce` keywords)

### Game, Big Tech & Fallback
- `Game.list` — Steam + Epic + Sony + Nintendo combined
- `Apple.list` — Apple services
- `Microsoft.list` — Microsoft services
- `Google.list` — Google services
- `ChinaMax.list` — Pure China core domains + WeChat whitelist + CF HKG Anycast CIDR (`162.159.128.0/18`)
- `Proxy.list` — Pure Global Proxy + GitHub + Cloudflare Turnstile (`challenges.cloudflare.com`)
