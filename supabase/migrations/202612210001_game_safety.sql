-- Prevent a started game from being returned to setup without a full reset.
CREATE OR REPLACE FUNCTION public.admin_set_game(p_started boolean, p_locked boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE v_started boolean;
BEGIN
  IF NOT public._is_mm_admin() THEN RAISE EXCEPTION 'Administrator access required.'; END IF;
  SELECT started INTO v_started FROM public.game_state WHERE id = true FOR UPDATE;
  IF v_started AND NOT p_started THEN
    RAISE EXCEPTION 'A started game cannot be stopped or returned to setup. Use Full reset instead.';
  END IF;
  IF p_started AND (SELECT count(*) FROM public.participants) < 2 THEN
    RAISE EXCEPTION 'Add at least two participants before starting.';
  END IF;
  UPDATE public.game_state SET started = p_started, locked = p_locked WHERE id = true;
  INSERT INTO public.audit_log(actor, action)
  VALUES ('M&M', CASE WHEN p_started AND NOT v_started THEN 'game_started'
                      WHEN p_locked THEN 'game_locked' ELSE 'game_unlocked' END);
  RETURN jsonb_build_object('message', 'Game settings updated.');
END;
$$;
REVOKE ALL ON FUNCTION public.admin_set_game(boolean, boolean) FROM public, anon;
GRANT EXECUTE ON FUNCTION public.admin_set_game(boolean, boolean) TO authenticated;
