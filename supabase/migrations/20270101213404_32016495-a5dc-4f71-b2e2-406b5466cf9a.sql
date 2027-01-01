-- 1. Telegram /dashboard sign-in links (24 h). Server-side only: RLS on, no policies.
CREATE TABLE public.dashboard_links (
  id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id uuid NOT NULL,
  token_hash text NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '24 hours'),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
GRANT ALL ON public.dashboard_links TO service_role;
ALTER TABLE public.dashboard_links ENABLE ROW LEVEL SECURITY;
CREATE INDEX dashboard_links_user_id_idx ON public.dashboard_links (user_id);

-- The bot calls this with the linked user's id and puts the returned token in the /dashboard link.
CREATE FUNCTION public.create_dashboard_link(p_user_id uuid)
RETURNS text
LANGUAGE plpgsql
SET search_path = ''
AS $$
DECLARE
  v_token text := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'user id is required' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.dashboard_links (user_id, token_hash)
  VALUES (p_user_id, encode(sha256(convert_to(v_token, 'UTF8')), 'hex'));
  RETURN v_token;
END;
$$;
REVOKE ALL ON FUNCTION public.create_dashboard_link(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.create_dashboard_link(uuid) TO service_role;

-- 2. Manual writes from the app. Runs as the caller (RLS applies) and tags the audit trigger's source.
CREATE FUNCTION public.aria_app_write(p_source text, p_table text, p_op text, p_id uuid DEFAULT NULL, p_data jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := (SELECT auth.uid());
  v_cols text;
  v_vals text;
  v_row jsonb;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'not authenticated' USING ERRCODE = '42501';
  END IF;
  IF p_source NOT IN ('web', 'desktop', 'android', 'ios') THEN
    RAISE EXCEPTION 'unknown source' USING ERRCODE = '22023';
  END IF;
  IF p_table NOT IN ('notes', 'reminders', 'calendar_events', 'financial_accounts', 'financial_transactions') THEN
    RAISE EXCEPTION 'unknown table' USING ERRCODE = '22023';
  END IF;
  IF p_op NOT IN ('insert', 'update', 'delete') THEN
    RAISE EXCEPTION 'unknown operation' USING ERRCODE = '22023';
  END IF;
  IF p_op <> 'insert' AND p_id IS NULL THEN
    RAISE EXCEPTION 'id is required' USING ERRCODE = '22023';
  END IF;

  PERFORM set_config('aria.source', p_source, true);

  IF p_op = 'delete' THEN
    EXECUTE format('DELETE FROM public.%I t WHERE t.id = $1 AND t.user_id = $2 RETURNING to_jsonb(t)', p_table)
      INTO v_row USING p_id, v_uid;
  ELSE
    SELECT string_agg(format('%I', a.attname), ', '), string_agg(format('r.%I', a.attname), ', ')
      INTO v_cols, v_vals
    FROM pg_catalog.pg_attribute a
    WHERE a.attrelid = format('public.%I', p_table)::regclass
      AND a.attnum > 0 AND NOT a.attisdropped
      AND p_data ? a.attname
      AND a.attname NOT IN ('id', 'user_id', 'created_at', 'updated_at');
    IF v_cols IS NULL THEN
      RAISE EXCEPTION 'no fields to write' USING ERRCODE = '22023';
    END IF;
    IF p_op = 'insert' THEN
      EXECUTE format(
        'INSERT INTO public.%I AS t (user_id, %s) SELECT $2, %s FROM jsonb_populate_record(NULL::public.%I, $1) r RETURNING to_jsonb(t)',
        p_table, v_cols, v_vals, p_table)
        INTO v_row USING p_data, v_uid;
    ELSE
      EXECUTE format(
        'UPDATE public.%I t SET (%s) = (SELECT %s FROM jsonb_populate_record(NULL::public.%I, $1) r), updated_at = now() WHERE t.id = $3 AND t.user_id = $2 RETURNING to_jsonb(t)',
        p_table, v_cols, v_vals, p_table)
        INTO v_row USING p_data, v_uid, p_id;
    END IF;
  END IF;

  IF v_row IS NULL THEN
    RAISE EXCEPTION 'record not found' USING ERRCODE = 'P0002';
  END IF;
  RETURN v_row;
END;
$$;
REVOKE ALL ON FUNCTION public.aria_app_write(text, text, text, uuid, jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.aria_app_write(text, text, text, uuid, jsonb) TO authenticated, service_role;

-- 3. Confirm or reject a pending agent action from the app.
CREATE FUNCTION public.aria_app_resolve_pending(p_source text, p_id uuid, p_approve boolean)
RETURNS jsonb
LANGUAGE plpgsql
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := (SELECT auth.uid());
  v_p public.agent_pending_actions%ROWTYPE;
  v_tool text;
  v_target uuid;
  v_tx uuid;
  v_done boolean;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'not authenticated' USING ERRCODE = '42501';
  END IF;
  IF p_source NOT IN ('web', 'desktop', 'android', 'ios') THEN
    RAISE EXCEPTION 'unknown source' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO v_p FROM public.agent_pending_actions WHERE id = p_id AND user_id = v_uid FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'record not found' USING ERRCODE = 'P0002';
  END IF;
  IF v_p.status <> 'pending' THEN
    RETURN jsonb_build_object('status', v_p.status);
  END IF;
  IF v_p.expires_at <= now() THEN
    UPDATE public.agent_pending_actions SET status = 'expired' WHERE id = p_id;
    RETURN jsonb_build_object('status', 'expired');
  END IF;

  PERFORM set_config('aria.source', p_source, true);
  v_tool := CASE WHEN v_p.action_type = 'financial_transaction' THEN 'financial_transaction' ELSE v_p.payload ->> 'tool_name' END;

  IF NOT p_approve THEN
    UPDATE public.agent_pending_actions SET status = 'rejected' WHERE id = p_id;
    INSERT INTO public.audit_events (user_id, entity_type, entity_id, action, source, after_data)
    VALUES (v_uid, 'agent_action', p_id, 'rejected', p_source,
      jsonb_build_object('tool_name', v_tool, 'details', jsonb_build_object('pending_action_id', p_id, 'summary', v_p.summary)));
    RETURN jsonb_build_object('status', 'rejected');
  END IF;

  IF v_p.action_type = 'financial_transaction' THEN
    INSERT INTO public.financial_transactions
      (user_id, account_id, transfer_to_account_id, category_id, kind, amount_minor, currency_code, description, occurred_at)
    VALUES (
      v_uid,
      (v_p.payload ->> 'account_id')::uuid,
      (v_p.payload ->> 'transfer_to_account_id')::uuid,
      (v_p.payload ->> 'category_id')::uuid,
      v_p.payload ->> 'kind',
      (v_p.payload ->> 'amount_minor')::bigint,
      COALESCE(v_p.payload ->> 'currency_code', 'RUB'),
      v_p.payload ->> 'description',
      COALESCE((v_p.payload ->> 'occurred_at')::timestamptz, now()))
    RETURNING id INTO v_tx;
    UPDATE public.agent_pending_actions
      SET status = 'executed', executed_at = now(), result = jsonb_build_object('transaction_id', v_tx)
      WHERE id = p_id;
    INSERT INTO public.audit_events (user_id, entity_type, entity_id, action, source, after_data)
    VALUES (v_uid, 'agent_action', p_id, 'executed', p_source,
      jsonb_build_object('tool_name', v_tool, 'details', jsonb_build_object('pending_action_id', p_id, 'transaction_id', v_tx)));
    RETURN jsonb_build_object('status', 'executed');
  END IF;

  IF v_p.action_type = 'agent_action' AND v_tool IN ('archive_transaction', 'archive_note') THEN
    v_target := (v_p.payload -> 'arguments' ->> 'id')::uuid;
    IF v_tool = 'archive_transaction' THEN
      UPDATE public.financial_transactions SET is_archived = true, updated_at = now()
        WHERE id = v_target AND user_id = v_uid AND is_archived = false;
    ELSE
      UPDATE public.notes SET is_archived = true, updated_at = now()
        WHERE id = v_target AND user_id = v_uid AND is_archived = false;
    END IF;
    v_done := FOUND;
    UPDATE public.agent_pending_actions
      SET status = CASE WHEN v_done THEN 'executed' ELSE 'failed' END,
          executed_at = now(),
          result = CASE WHEN v_done THEN jsonb_build_object('archived', true)
                        ELSE jsonb_build_object('error', 'Запись не найдена или уже находится в архиве.') END
      WHERE id = p_id;
    INSERT INTO public.audit_events (user_id, entity_type, entity_id, action, source, after_data)
    VALUES (v_uid, 'agent_action', p_id, CASE WHEN v_done THEN 'executed' ELSE 'failed' END, p_source,
      jsonb_build_object('tool_name', v_tool, 'details', jsonb_build_object('pending_action_id', p_id)));
    RETURN jsonb_build_object('status', CASE WHEN v_done THEN 'executed' ELSE 'failed' END);
  END IF;

  -- Anything else needs the agent's own tools: it is confirmed in Telegram.
  RETURN jsonb_build_object('status', 'unsupported');
END;
$$;
REVOKE ALL ON FUNCTION public.aria_app_resolve_pending(text, uuid, boolean) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.aria_app_resolve_pending(text, uuid, boolean) TO authenticated, service_role;