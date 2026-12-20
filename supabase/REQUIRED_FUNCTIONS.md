# Required Supabase database API

The frontend expects these PostgreSQL RPC functions. They are intentionally documented here rather than creating permissive public policies that could expose secret assignments.

- `public_game_state()` — public-safe game status and participant names/status only; never return recipient mappings or access codes.
- `draw_for_participant(p_name text, p_code text)` — transactionally validate exact name + private code, ensure the participant has not drawn, exclude self and already-assigned recipients, and verify a complete valid matching remains before committing. Return only the caller's recipient.
- `get_my_assignment(p_name text, p_code text)` — return only that participant's own recipient after validating the private code.
- `admin_add_participant(p_name text)` — admin-only; create participant and generate a high-entropy private access code, returning the code once to the admin.
- `admin_remove_participant(p_id uuid)` — admin-only; allow only before game start/assignment.
- `admin_set_game(p_started boolean, p_locked boolean)` — admin-only.
- `admin_undo_last_spin()` — admin-only; undo latest committed assignment and log it.
- `admin_reset_game()` — admin-only; clear assignments and spin history, preserving configured participants.
- `admin_results()` — admin-only; return assignments and audit history.

All privileged functions must use `SECURITY DEFINER`, a fixed safe `search_path`, explicit `auth.uid()` administrator authorization, and row locking/transactions for draws. Enable RLS on every table and grant browser users execute access only to the intended RPCs. Create the administrator account through Supabase Auth, then add its `auth.users.id` to a private admin allowlist table. Do not store an admin password in source code.
