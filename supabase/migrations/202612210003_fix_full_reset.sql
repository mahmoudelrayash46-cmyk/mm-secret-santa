-- Repair full reset with explicit WHERE clauses.
-- Participants are retained; assignments and draw status are cleared.
CREATE OR REPLACE FUNCTION public.admin_reset_game()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NOT public._is_mm_admin() THEN
    RAISE EXCEPTION 'Administrator access required.';
  END IF;

  PERFORM 1
  FROM public.game_state
  WHERE id = true
  FOR UPDATE;

  UPDATE public.participants
  SET recipient_id = NULL,
      drawn_at = NULL
  WHERE id IS NOT NULL;

  UPDATE public.game_state
  SET started = false,
      locked = false
  WHERE id = true;

  DELETE FROM public.audit_log
  WHERE action IN ('draw_completed', 'draw_undone');

  INSERT INTO public.audit_log(actor, action)
  VALUES ('M&M', 'game_reset');

  RETURN jsonb_build_object(
    'message',
    'Game reset. Participants and their access codes were retained.'
  );
END;
$$;

REVOKE ALL ON FUNCTION public.admin_reset_game() FROM public, anon;
GRANT EXECUTE ON FUNCTION public.admin_reset_game() TO authenticated;
