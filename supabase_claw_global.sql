-- ============================================================================
-- 🕹️ 인형뽑기 · 열쇠뽑기 v2 — 전섭(전체 서버) 실시간 동기화 SQL
-- ----------------------------------------------------------------------------
-- · Supabase Dashboard > SQL Editor 에서 한 번만 실행하면 돼요. (여러 번 실행해도 안전)
-- · 온결(Ongyeol) 테이블(ongyeol_*, users, messages ...)과 낚시(fishing_*)
--   테이블과는 완전히 분리된 claw_* 전용 객체만 새로 만듭니다.
--   기존 온결·낚시 데이터는 절대 건드리지 않아요!
-- · 클라이언트는 anon(publishable) key만 사용하고, 쓰기는 아래 RPC(관리자 PIN 검증)
--   를 통해서만 가능합니다. service_role key는 절대 넣지 마세요.
-- · 기본 관리자 PIN은 1217 입니다. SQL 실행 후 아래 명령으로 바꿀 수 있어요:
--       select public.claw_admin_set_pin('1217', '새PIN');
--   (게임 관리자 패널 > ⚙️ 설정 > 관리자 PIN 변경에서 바꾸면 전섭 PIN도 함께 바뀜)
-- ============================================================================

create extension if not exists pgcrypto with schema extensions;

-- ─────────────────────────────────────────────────────────────
-- 1) 전섭 상태 (단일 행 id = 1)
--    strength    : { plush:{...}, key:{...} }  집게 강도 설정(약/보통/강/커스텀)
--    physics     : { swingSensitivity, guardMult } 와리가리 세기 · 출구 가드 높이
--    economy     : { costPerPlay, refillAmount, infiniteCoins } 무료 코인/플레이 설정
--    weights     : { plush:{...}, key:{...} }  확률 가중치(열쇠 확률 배율 조절 포함)
--    custom_keys : [ { id, name, color, points, weight } ] 커스텀 열쇠 등급
--    notice      : { on, text } 상단 전광판 공지
--    normal_notice    : { text, at, id } 일반 공지(2초 자동 닫힘)
--    emergency_notice : { text, at, id } 긴급 공지(2초 자동 닫힘)
--    effects     : { godUntil, rave, jackpot, zeroG, slow, freeUntil } 모드 효과
--    boost       : { plush, key, until } 고등급 확률 부스트 배율/만료시각
--    updates     : [ { ver, date, title, body } ] 업데이트 로그
--    app_version : 앱 버전 표시 문자열
-- ─────────────────────────────────────────────────────────────
create table if not exists public.claw_global_state (
  id               integer primary key default 1 check (id = 1),
  strength         jsonb,
  physics          jsonb,
  economy          jsonb,
  weights          jsonb,
  custom_keys      jsonb,
  notice           jsonb,
  normal_notice    jsonb,
  emergency_notice jsonb,
  effects          jsonb,
  boost            jsonb,
  updates          jsonb,
  app_version      text,
  revision         bigint not null default 0,
  updated_at       timestamptz not null default now()
);

insert into public.claw_global_state (id) values (1)
on conflict (id) do nothing;

-- ─────────────────────────────────────────────────────────────
-- 2) 전섭 이벤트 로그 : 코인 선물·무료 뽑기·공지·황금 열쇠 폭우·모드 등
--    (클라이언트는 최근 2시간 이벤트만 읽고, event_id로 중복 수령을 막아요)
-- ─────────────────────────────────────────────────────────────
create table if not exists public.claw_global_events (
  id          bigint generated always as identity primary key,
  event_id    text not null unique,
  kind        text not null check (kind in (
                'coin_gift','free_play','notice','normal_notice','key_rain',
                'mode','strength_override','reset','fx','boost'
              )),
  payload     jsonb not null default '{}'::jsonb,
  sender      text,
  created_at  timestamptz not null default now()
);

create index if not exists claw_global_events_created_idx
  on public.claw_global_events (created_at desc);

-- ─────────────────────────────────────────────────────────────
-- 3) 전섭 관리자 PIN 설정 (해시 저장 + 5회 실패 시 60초 잠금)
--    ⚠️ 기본 PIN은 1217 입니다. SQL 실행 후 아래 명령으로 꼭 바꿔 주세요:
--       select public.claw_admin_set_pin('1217', '새PIN');
-- ─────────────────────────────────────────────────────────────
create table if not exists public.claw_admin_config (
  id            integer primary key default 1 check (id = 1),
  pin_hash      text not null,
  fail_count    integer not null default 0,
  locked_until  timestamptz,
  updated_at    timestamptz not null default now()
);

alter table public.claw_admin_config add column if not exists fail_count integer not null default 0;
alter table public.claw_admin_config add column if not exists locked_until timestamptz;

insert into public.claw_admin_config (id, pin_hash)
select 1, extensions.crypt('1217', extensions.gen_salt('bf', 8))
where not exists (select 1 from public.claw_admin_config where id = 1);

-- ─────────────────────────────────────────────────────────────
-- 4) 행 수준 보안 (RLS) · 권한
-- ─────────────────────────────────────────────────────────────
alter table public.claw_global_state  enable row level security;
alter table public.claw_global_events enable row level security;
alter table public.claw_admin_config  enable row level security;

revoke all on public.claw_global_state  from anon, authenticated;
revoke all on public.claw_global_events from anon, authenticated;
revoke all on public.claw_admin_config  from anon, authenticated;

-- 누구나 읽기: 전섭 상태 1행 / 최근 2시간 이벤트
grant select on public.claw_global_state  to anon, authenticated;
grant select on public.claw_global_events to anon, authenticated;
-- (쓰기 권한은 아래 SECURITY DEFINER RPC만 가능. anon/authenticated에게 부여하지 않음)

drop policy if exists claw_gs_public_read on public.claw_global_state;
create policy claw_gs_public_read
  on public.claw_global_state for select
  to anon, authenticated
  using (id = 1);

drop policy if exists claw_ge_public_read on public.claw_global_events;
create policy claw_ge_public_read
  on public.claw_global_events for select
  to anon, authenticated
  using (created_at > now() - interval '2 hours');

-- ─────────────────────────────────────────────────────────────
-- 5) 내부 PIN 검증 헬퍼 (직접 호출 금지)
--    반환: null = 통과 / 'bad_pin' / 'locked' / 'no_config'
-- ─────────────────────────────────────────────────────────────
create or replace function public.claw__check_pin(p_pin text)
returns text
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  c public.claw_admin_config%rowtype;
begin
  select * into c from public.claw_admin_config where id = 1;
  if not found then return 'no_config'; end if;
  if c.locked_until is not null and c.locked_until > now() then return 'locked'; end if;
  if c.pin_hash = extensions.crypt(coalesce(p_pin, ''), c.pin_hash) then
    update public.claw_admin_config
       set fail_count = 0, locked_until = null, updated_at = now()
     where id = 1;
    return null;
  end if;
  update public.claw_admin_config
     set fail_count = c.fail_count + 1,
         locked_until = case when c.fail_count + 1 >= 5 then now() + interval '60 seconds' else c.locked_until end,
         updated_at = now()
   where id = 1;
  return 'bad_pin';
end;
$$;

revoke all on function public.claw__check_pin(text) from public, anon, authenticated;

-- ─────────────────────────────────────────────────────────────
-- 6) 관리자 RPC
-- ─────────────────────────────────────────────────────────────
-- 6-1) PIN 확인용
create or replace function public.claw_verify_admin(p_pin text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
begin
  return public.claw__check_pin(p_pin) is null;
end;
$$;

-- 6-2) 전섭 관리자 PIN 변경
create or replace function public.claw_admin_set_pin(p_old text, p_new text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare v_res text;
begin
  if p_new is null or p_new !~ '^\d{4,8}$' then
    return jsonb_build_object('ok', false, 'error', 'bad_format');
  end if;
  v_res := public.claw__check_pin(p_old);
  if v_res is not null then
    return jsonb_build_object('ok', false, 'error', v_res);
  end if;
  update public.claw_admin_config
     set pin_hash = extensions.crypt(p_new, extensions.gen_salt('bf', 8)),
         fail_count = 0, locked_until = null, updated_at = now()
   where id = 1;
  return jsonb_build_object('ok', true);
end;
$$;

-- 6-3) 전섭 상태 저장 (관리자 PIN 필요)
--      p_patch 에 담긴 키만 골라서 갱신하고 revision을 +1 해요.
--      (집게 강도·물리·코인/무료 설정·확률 가중치·커스텀 열쇠·공지·효과·부스트·업데이트·버전)
--      강도/물리·모드·부스트 변경은 claw_global_events 에도 자동 기록돼요.
create or replace function public.claw_admin_set_state(
  p_pin text,
  p_patch jsonb,
  p_sender text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_res text;
  v_patch jsonb := coalesce(p_patch, '{}'::jsonb);
  v_rev bigint;
  v_sender text := left(coalesce(nullif(btrim(p_sender), ''), '어드민'), 24);
  v_kind text;
  v_payload jsonb;
  v_event_id text;
  v_strength jsonb;
  v_physics jsonb;
  v_effects jsonb;
  v_boost jsonb;
begin
  v_res := public.claw__check_pin(p_pin);
  if v_res is not null then
    return jsonb_build_object('ok', false, 'error', v_res);
  end if;
  if jsonb_typeof(v_patch) <> 'object' then
    return jsonb_build_object('ok', false, 'error', 'bad_patch');
  end if;
  if octet_length(v_patch::text) > 60000 then
    return jsonb_build_object('ok', false, 'error', 'payload_too_large');
  end if;

  update public.claw_global_state set
    strength         = case when v_patch ? 'strength'         then v_patch->'strength'         else strength         end,
    physics          = case when v_patch ? 'physics'          then v_patch->'physics'          else physics          end,
    economy          = case when v_patch ? 'economy'          then v_patch->'economy'          else economy          end,
    weights          = case when v_patch ? 'weights'          then v_patch->'weights'          else weights          end,
    custom_keys      = case when v_patch ? 'custom_keys'      then v_patch->'custom_keys'      else custom_keys      end,
    notice           = case when v_patch ? 'notice'           then v_patch->'notice'           else notice           end,
    normal_notice    = case when v_patch ? 'normal_notice'    then v_patch->'normal_notice'    else normal_notice    end,
    emergency_notice = case when v_patch ? 'emergency_notice' then v_patch->'emergency_notice' else emergency_notice end,
    effects          = case when v_patch ? 'effects'          then v_patch->'effects'          else effects          end,
    boost            = case when v_patch ? 'boost'            then v_patch->'boost'            else boost            end,
    updates          = case when v_patch ? 'updates'          then v_patch->'updates'          else updates          end,
    app_version      = case when v_patch ? 'app_version'      then left(coalesce(v_patch->>'app_version', 'v2.0'), 40) else app_version end,
    revision         = revision + 1,
    updated_at       = now()
  where id = 1
  returning revision, strength, physics, effects, boost
    into v_rev, v_strength, v_physics, v_effects, v_boost;

  if v_patch ? 'strength' or v_patch ? 'physics' then
    v_kind := 'strength_override';
    v_payload := jsonb_build_object('strength', v_strength, 'physics', v_physics);
  elsif v_patch ? 'effects' then
    v_kind := 'mode';
    v_payload := jsonb_build_object('effects', coalesce(v_effects, '{}'::jsonb));
  elsif v_patch ? 'boost' then
    v_kind := 'boost';
    v_payload := jsonb_build_object('boost', coalesce(v_boost, '{}'::jsonb));
  end if;

  if v_kind is not null then
    v_event_id := 's_' || to_char(clock_timestamp(), 'YYYYMMDDHH24MISSUS') || '_' || substr(md5(random()::text), 1, 6);
    v_payload := jsonb_set(v_payload, '{eventId}', to_jsonb(v_event_id), true);
    v_payload := jsonb_set(v_payload, '{from}', to_jsonb(v_sender), true);
    insert into public.claw_global_events (event_id, kind, payload, sender)
    values (v_event_id, v_kind, v_payload, v_sender);
  end if;

  return jsonb_build_object('ok', true, 'revision', v_rev);
end;
$$;

-- 6-4) 전섭 이벤트 발행 (관리자 PIN 필요)
--      kind: coin_gift / free_play / notice / normal_notice / key_rain /
--            mode / strength_override / reset / fx / boost
create or replace function public.claw_admin_push_event(
  p_pin text,
  p_kind text,
  p_payload jsonb,
  p_sender text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_res text;
  v_payload jsonb := coalesce(p_payload, '{}'::jsonb);
  v_event_id text;
  v_sender text := left(coalesce(nullif(btrim(p_sender), ''), '어드민'), 24);
  v_rev bigint;
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
  v_text text;
  v_secs numeric;
  v_effects jsonb;
begin
  v_res := public.claw__check_pin(p_pin);
  if v_res is not null then
    return jsonb_build_object('ok', false, 'error', v_res);
  end if;
  if p_kind is null or p_kind not in (
    'coin_gift','free_play','notice','normal_notice','key_rain',
    'mode','strength_override','reset','fx','boost'
  ) then
    return jsonb_build_object('ok', false, 'error', 'bad_kind');
  end if;
  if octet_length(v_payload::text) > 12000 then
    return jsonb_build_object('ok', false, 'error', 'payload_too_large');
  end if;

  v_event_id := coalesce(
    nullif(v_payload->>'eventId', ''),
    'g_' || to_char(clock_timestamp(), 'YYYYMMDDHH24MISSUS') || '_' || substr(md5(random()::text), 1, 6)
  );
  v_payload := jsonb_set(v_payload, '{eventId}', to_jsonb(v_event_id), true);
  v_payload := jsonb_set(v_payload, '{from}', to_jsonb(v_sender), true);

  if p_kind = 'notice' then
    v_text := left(coalesce(v_payload->>'text', ''), 160);
    update public.claw_global_state
       set emergency_notice = jsonb_build_object('text', v_text, 'at', v_now, 'id', v_event_id),
           revision = revision + 1, updated_at = now()
     where id = 1 returning revision into v_rev;

  elsif p_kind = 'normal_notice' then
    v_text := left(coalesce(v_payload->>'text', ''), 160);
    update public.claw_global_state
       set normal_notice = jsonb_build_object('text', v_text, 'at', v_now, 'id', v_event_id),
           revision = revision + 1, updated_at = now()
     where id = 1 returning revision into v_rev;

  elsif p_kind = 'mode' then
    v_effects := coalesce(v_payload->'effects', '{}'::jsonb);
    v_payload := jsonb_set(v_payload, '{effects}', v_effects, true);
    update public.claw_global_state
       set effects = v_effects, revision = revision + 1, updated_at = now()
     where id = 1 returning revision into v_rev;

  elsif p_kind = 'free_play' then
    v_secs := coalesce((v_payload->>'seconds')::numeric, 0);
    if v_secs > 0 then
      update public.claw_global_state
         set effects = coalesce(effects, '{}'::jsonb) || jsonb_build_object('freeUntil', (v_now + (v_secs * 1000)::bigint)),
             revision = revision + 1, updated_at = now()
       where id = 1 returning revision into v_rev;
    end if;

  elsif p_kind = 'boost' then
    update public.claw_global_state
       set boost = coalesce(v_payload->'boost', '{}'::jsonb),
           revision = revision + 1, updated_at = now()
     where id = 1 returning revision into v_rev;

  elsif p_kind = 'strength_override' then
    update public.claw_global_state
       set strength = coalesce(v_payload->'strength', strength),
           physics  = coalesce(v_payload->'physics', physics),
           revision = revision + 1, updated_at = now()
     where id = 1 returning revision into v_rev;

  elsif p_kind = 'reset' then
    update public.claw_global_state
       set strength = null, physics = null, economy = null, weights = null, custom_keys = null,
           notice = null, normal_notice = null, emergency_notice = null,
           effects = null, boost = null, updates = null, app_version = null,
           revision = revision + 1, updated_at = now()
     where id = 1 returning revision into v_rev;
  end if;

  insert into public.claw_global_events (event_id, kind, payload, sender)
  values (v_event_id, p_kind, v_payload, v_sender);

  return jsonb_build_object('ok', true, 'eventId', v_event_id, 'revision', v_rev);
end;
$$;

revoke all on function public.claw_verify_admin(text) from public;
revoke all on function public.claw_admin_set_pin(text, text) from public;
revoke all on function public.claw_admin_set_state(text, jsonb, text) from public;
revoke all on function public.claw_admin_push_event(text, text, jsonb, text) from public;
grant execute on function public.claw_verify_admin(text) to anon, authenticated;
grant execute on function public.claw_admin_set_pin(text, text) to anon, authenticated;
grant execute on function public.claw_admin_set_state(text, jsonb, text) to anon, authenticated;
grant execute on function public.claw_admin_push_event(text, text, jsonb, text) to anon, authenticated;

-- ─────────────────────────────────────────────────────────────
-- 7) Realtime(실시간 Postgres Changes) 발행 목록에 추가
-- ─────────────────────────────────────────────────────────────
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    begin
      alter publication supabase_realtime add table public.claw_global_events;
    exception when duplicate_object then null;
    end;
    begin
      alter publication supabase_realtime add table public.claw_global_state;
    exception when duplicate_object then null;
    end;
  end if;
end $$;

-- PostgREST 스키마 캐시 새로고침
notify pgrst, 'reload schema';

-- 완료! 이제 인형뽑기 사이트가 전섭(글로벌)으로 실시간 연결돼요.
