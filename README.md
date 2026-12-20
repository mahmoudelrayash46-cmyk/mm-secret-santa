# M&M Secret Santa

A React + Vite Secret Santa frontend prepared for deployment to Vercel with Supabase.

## Before publishing

This package is the application source, not a live deployment. It needs a Supabase database schema/functions and Vercel environment variables before it can safely run online. Do not add real participant data until the database security setup has been applied and tested.

## Supabase values

Project URL: `https://xsypazvgehyndxfxovvc.supabase.co`

Publishable key: use the `sb_publishable_...` key you copied. It is a public client key; database security must be enforced by RLS and server-side RPC functions. Never put a Supabase secret/service-role key in this project.

## Local environment file

Create `.env` from `.env.example` and fill in:

- `VITE_SUPABASE_URL`
- `VITE_SUPABASE_ANON_KEY` (the Supabase publishable key)

## Run locally

```bash
npm install
npm run dev
```

## Deploy to Vercel

1. Create a GitHub repository and upload this project.
2. In Vercel choose Add New → Project and import the repository.
3. Add `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` under Environment Variables.
4. Deploy.

## Important implementation status

The frontend is a first implementation scaffold. The Supabase RPC functions referenced by the UI (listed in `src/App.jsx`) must exist and be security-tested before deployment. In particular, the admin functions must check an authenticated administrator allowlist, participant assignment retrieval must require the private access code, and the draw operation must be transactional and guarantee a valid remaining no-self assignment. Do not expose admin results through public table reads.
