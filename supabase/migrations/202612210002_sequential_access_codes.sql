-- Sequential, admin-visible participant access codes.
-- Existing access codes are replaced with 1..N in registration order.
ALTER TABLE public.participants ADD COLUMN IF NOT EXISTS access_code text;

WITH numbered AS (
  SELECT id, row_number() OVER (ORDER BY created_at, name) AS code_number
  FROM public.participants
)
UPDATE public.participants p
SET access_code = numbered.code_number::text,
    access_code_hash = encode(extensions.digest(numbered.code_number::text, 'sha256'), 'hex')
FROM numbered
WHERE p.id = numbered.id;

CREATE UNIQUE INDEX IF NOT EXISTS participants_access_code_unique
ON public.participants(access_code);

CREATE SEQUENCE IF NOT EXISTS public.participant_access_code_seq AS bigint START WITH 1;
SELECT setval(
  'public.participant_access_code_seq',
  GREATEST(COALESCE((SELECT max(access_code::bigint) FROM public.participants), 0), 1),
  COALESCE((SELECT max(access_code::bigint) FROM public.participants), 0) > 0
);

CREATE OR REPLACE FUNCTION public.admin_add_participant(p_name text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, extensions
AS $$
DECLARE
  v_code text;
  v_id uuid;
BEGIN
  IF NOT public._is_mm_admin() THEN
    RAISE EXCEPTION 'Administrator access required.';
  END IF;
  IF p_name IS NULL OR length(trim(p_name)) = 0 THEN
    RAISE EXCEPTION 'Enter a participant name.';
  END IF;
  IF EXISTS (SELECT 1 FROM public.game_state WHERE id = true AND started) THEN
    RAISE EXCEPTION 'Participants cannot be changed after the game starts.';
  END IF;

  v_code := nextval('public.participant_access_code_seq')::text;
  INSERT INTO public.participants(name, access_code, access_code_hash)
  VALUES (trim(p_name), v_code, encode(extensions.digest(v_code, 'sha256'), 'hex'))
  RETURNING id INTO v_id;

  INSERT INTO public.audit_log(actor, action, giver_name)
  VALUES ('M&M', 'participant_added', trim(p_name));

  RETURN jsonb_build_object('id', v_id, 'name', trim(p_name), 'access_code', v_code);
EXCEPTION
  WHEN unique_violation THEN
    RAISE EXCEPTION 'That exact participant name is already registered.';
END;
$$;

CREATE OR REPLACE FUNCTION public.admin_results()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NOT public._is_mm_admin() THEN
    RAISE EXCEPTION 'Administrator access required.';
  END IF;
  RETURN jsonb_build_object(
    'assignments', COALESCE((
      SELECT jsonb_agg(
        jsonb_build_object(
          'giver_name', g.name,
          'recipient_name', r.name,
          'drawn', (g.drawn_at IS NOT NULL),
          'drawn_at', g.drawn_at,
          'access_code', g.access_code,
          'participant_id', g.id
        ) ORDER BY g.name
      )
      FROM public.participants g
      LEFT JOIN public.participants r ON r.id = g.recipient_id
    ), '[]'::jsonb),
    'history', COALESCE((
      SELECT jsonb_agg(to_jsonb(a) ORDER BY a.created_at DESC)
      FROM public.audit_log a
    ), '[]'::jsonb)
  );
END;
$$;

REVOKE ALL ON FUNCTION public.admin_add_participant(text) FROM public, anon;
GRANT EXECUTE ON FUNCTION public.admin_add_participant(text) TO authenticated;
REVOKE ALL ON FUNCTION public.admin_results() FROM public, anon;
GRANT EXECUTE ON FUNCTION public.admin_results() TO authenticated;
