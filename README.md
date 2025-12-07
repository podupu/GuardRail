# GuardRail AI

**AI Governance & Data Loss Prevention Platform**

GuardRail acts as a secure layer between your employees and public AI models like ChatGPT, Claude, and Gemini. It monitors and redacts sensitive data in real-time to prevent data leaks.

---

## 🚀 Features

- **Real-time Monitoring**: Detects sensitive data before it's sent to AI models
- **Smart Redaction**: Blocks or redacts PII, credentials, financial data, and more
- **Browser Extension**: Works seamlessly with ChatGPT, Claude, Gemini, and 15+ AI platforms
- **Centralized Dashboard**: Manage policies, view analytics, and monitor violations
- **Shadow AI Discovery**: Identify which AI tools your team is using
- **Custom Policies**: Configure detection rules for your organization's needs

---

## 📦 Project Structure

```
guardrail-ai/
├── dashboard/          # Next.js admin dashboard
│   ├── src/
│   │   ├── app/       # Next.js App Router pages
│   │   ├── components/# React components
│   │   ├── lib/       # Utilities (logger, env validation)
│   │   └── utils/     # Supabase clients
│   └── package.json
│
├── extension/         # Browser extension (Plasmo)
│   ├── src/
│   │   ├── lib/       # Storage, logger, Supabase client
│   │   └── services/  # Redaction engine
│   ├── content.tsx    # Content script (injected into AI sites)
│   ├── popup.tsx      # Extension popup UI
│   └── package.json
│
└── IMPLEMENTATION_PLAN.md  # Security fixes & roadmap
```

---

## 🛠️ Setup Instructions

### Prerequisites

- Node.js 18+ and npm
- Supabase account ([supabase.com](https://supabase.com))
- Chrome/Edge browser (for extension development)

### 1️⃣ Clone the Repository

```bash
git clone <your-repo-url>
cd guardrail-ai
```

### 2️⃣ Set Up Supabase

1. Create a new Supabase project at [supabase.com](https://supabase.com)
2. Run the SQL migrations in the `supabase_*.sql` files to create tables:
   - `supabase_schema_update_v2.sql` - Main schema
   - `supabase_migration_redaction.sql` - Redaction policies

3. Enable Row Level Security (RLS) on all tables
4. Copy your Supabase URL and anon key from Project Settings → API

### 3️⃣ Dashboard Setup

```bash
cd dashboard
npm install
```

Create `dashboard/.env.local`:

```env
NEXT_PUBLIC_SUPABASE_URL=https://your-project.supabase.co
NEXT_PUBLIC_SUPABASE_PUBLISHABLE_DEFAULT_KEY=your-anon-key
NEXT_PUBLIC_APP_URL=http://localhost:3000
```

Run the dashboard:

```bash
npm run dev
# Visit http://localhost:3000
```

Build for production:

```bash
npm run build
npm start
```

### 4️⃣ Extension Setup

```bash
cd extension
npm install
```

Create `extension/.env`:

```env
PLASMO_PUBLIC_SUPABASE_URL=https://your-project.supabase.co
PLASMO_PUBLIC_SUPABASE_KEY=your-anon-key
PLASMO_PUBLIC_DASHBOARD_URL=http://localhost:3000
```

Build the extension:

```bash
npm run build
# Or for development with hot reload:
npm run dev
```

Load in Chrome:
1. Open `chrome://extensions/`
2. Enable "Developer mode"
3. Click "Load unpacked"
4. Select the `extension/build/chrome-mv3-dev` (or `chrome-mv3-prod`) folder

---

## 🔐 Environment Variables

### Dashboard Required Variables

| Variable | Description | Example |
|----------|-------------|---------|
| `NEXT_PUBLIC_SUPABASE_URL` | Your Supabase project URL | `https://xxx.supabase.co` |
| `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_DEFAULT_KEY` | Supabase anon/public key | `eyJhbGc...` |
| `NEXT_PUBLIC_APP_URL` | Dashboard URL | `http://localhost:3000` |

### Extension Required Variables

| Variable | Description | Example |
|----------|-------------|---------|
| `PLASMO_PUBLIC_SUPABASE_URL` | Your Supabase project URL | `https://xxx.supabase.co` |
| `PLASMO_PUBLIC_SUPABASE_KEY` | Supabase anon/public key | `eyJhbGc...` |
| `PLASMO_PUBLIC_DASHBOARD_URL` | Dashboard URL for auth redirects | `http://localhost:3000` |

> ⚠️ **Never commit `.env` files!** Use `.env.example` as a template.

---

## 🧪 Testing

Test files are located in the root directory (`test-*.js`). These validate the redaction engine:

```bash
node test-comprehensive-redaction.js
node test-sample-doc.js
```

> **Note**: All credentials in test files are fake and used only for validation.

---

## 🏗️ Architecture

### Authentication Flow

1. User signs up/logs in via dashboard (Supabase Auth)
2. Dashboard creates organization record with `org_id`
3. Extension popup redirects to dashboard for login
4. After login, session is stored in Chrome Storage
5. Content script reads `org_id` from storage for API calls

### Data Flow

```
User types in AI chat
    ↓
Content script monitors input
    ↓
Fetch policies from Supabase (filtered by org_id)
    ↓
Run text through redaction engine
    ↓
Block/Redact/Warn based on policy
    ↓
Log violation to Supabase
```

### Security Features

- ✅ **No hardcoded credentials** - All secrets in env variables
- ✅ **Environment validation** - App fails fast if config missing
- ✅ **Sanitized logging** - Sensitive fields automatically redacted
- ✅ **Error boundaries** - Graceful crash recovery
- ✅ **Session management** - Automatic token refresh
- ✅ **Multi-tenant isolation** - RLS policies per organization

---

## 📊 Database Schema

### Tables

- **`organizations`** - Company/team accounts
- **`policies`** - Data detection rules (per org)
- **`logs`** - Violation audit trail
- **`users`** - User accounts (managed by Supabase Auth)

### Key Relationships

```sql
organizations (1) ←→ (N) policies
organizations (1) ←→ (N) logs
users (N) ←→ (1) organizations
```

---

## 🚢 Deployment

### Dashboard (Vercel)

```bash
cd dashboard
vercel
```

Set environment variables in Vercel dashboard.

### Extension (Chrome Web Store)

```bash
cd extension
npm run build
# Upload extension/build/chrome-mv3-prod to Chrome Web Store
```

---

## 🛡️ Security Considerations

- Always use HTTPS in production
- Enable Supabase RLS on all tables
- Rotate API keys regularly
- Monitor logs for suspicious activity
- Use environment-specific Supabase projects (dev/staging/prod)

---

## 📝 Development Notes

### Adding New AI Platforms

Edit `extension/content.tsx` and add URL to `config.matches`:

```typescript
export const config: PlasmoCSConfig = {
  matches: [
    "https://chatgpt.com/*",
    "https://your-new-ai-site.com/*"  // Add here
  ]
}
```

### Adding New Detection Patterns

Update policies in dashboard or directly in Supabase:

```sql
INSERT INTO policies (org_id, name, pattern, type, action)
VALUES (
  'your-org-id',
  'Custom API Key Pattern',
  'mycompany_[a-zA-Z0-9]{32}',
  'api_key',
  'block'
);
```

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## 📄 License

[Add your license here]

---

## 🆘 Troubleshooting

### Extension not detecting text

- Ensure you're logged in (click extension icon)
- Check that the AI site is in `content.tsx` matches list
- Open browser console and look for GuardRail debug logs

### Dashboard login fails

- Verify Supabase credentials in `.env.local`
- Check Supabase logs for auth errors
- Ensure email confirmation is disabled (for development)

### Policies not syncing

- Confirm `org_id` matches between dashboard and extension
- Check browser console for CORS errors
- Verify RLS policies allow read access

---

## 📧 Support

For issues or questions, please open a GitHub issue or contact [your-email].
