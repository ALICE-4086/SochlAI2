-- =====================================================================
-- ScholAI 묻고 답하기(Q&A) 스키마
-- Supabase 대시보드 → SQL Editor 에서 이 파일 전체를 그대로 실행하세요.
-- 외부 사용자는 익명(anon) 권한으로 질문 작성/열람만 가능하고,
-- 운영자는 Supabase Auth 로그인 후 qna_admins 에 등록된 계정만 답변할 수 있습니다.
-- =====================================================================

-- 비밀번호 해시는 확장(pgcrypto) 없이 PostgreSQL 내장 sha256() 함수를 사용합니다.
-- (프로젝트마다 pgcrypto가 설치되는 스키마가 달라 digest()가 안 잡히는 문제를 피하기 위함)

-- ---------------------------------------------------------------------
-- 1. 질문/답변 테이블
-- ---------------------------------------------------------------------
create table if not exists public.qna_questions (
  id            bigint generated always as identity primary key,
  created_at    timestamptz not null default now(),
  title         text not null check (char_length(title) between 1 and 200),
  content       text not null check (char_length(content) between 1 and 5000),
  author_name   text not null default '익명' check (char_length(author_name) between 1 and 30),
  password_hash text not null,
  is_private    boolean not null default true,
  is_answered   boolean not null default false,
  answer_content text check (answer_content is null or char_length(answer_content) <= 5000),
  answered_at   timestamptz,
  answered_by   text
);

alter table public.qna_questions enable row level security;

-- 테이블에는 어떤 직접 권한도 주지 않습니다(select/insert/update 전부 차단).
-- 공개 목록/작성/열람은 아래 RPC 함수(SECURITY DEFINER)를 통해서만 가능합니다.
revoke all on public.qna_questions from anon, authenticated;

-- ---------------------------------------------------------------------
-- 2. 운영자(관리자) 계정 매핑 테이블
--    Supabase Auth 로 로그인한 사용자 중, 여기 등록된 user_id만 "운영자"로 인정합니다.
-- ---------------------------------------------------------------------
create table if not exists public.qna_admins (
  user_id  uuid primary key references auth.users(id) on delete cascade,
  email    text,
  added_at timestamptz not null default now()
);

alter table public.qna_admins enable row level security;
revoke all on public.qna_admins from anon, authenticated;

create or replace function public.qna_is_admin()
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.qna_admins a where a.user_id = auth.uid()
  );
$$;

revoke all on function public.qna_is_admin() from public;
grant execute on function public.qna_is_admin() to authenticated;

-- 운영자만 자기 목록을 확인할 수 있게 최소한의 select 정책 (선택적, 없어도 무방)
drop policy if exists "admin can read own admin row" on public.qna_admins;
create policy "admin can read own admin row"
  on public.qna_admins for select
  to authenticated
  using (user_id = auth.uid());

-- ---------------------------------------------------------------------
-- 3. 운영자 전용: 질문 테이블 직접 접근 정책
--    (관리자 페이지는 supabase-js 로 테이블에 직접 select/update 합니다)
-- ---------------------------------------------------------------------
drop policy if exists "admin can read all questions" on public.qna_questions;
create policy "admin can read all questions"
  on public.qna_questions for select
  to authenticated
  using (public.qna_is_admin());

drop policy if exists "admin can answer questions" on public.qna_questions;
create policy "admin can answer questions"
  on public.qna_questions for update
  to authenticated
  using (public.qna_is_admin())
  with check (public.qna_is_admin());

-- 운영자가 UPDATE 권한을 갖더라도 질문 원문/비밀번호는 건드릴 수 없도록 강제하고,
-- 답변 내용이 바뀌면 자동으로 is_answered/answered_at 을 채워주는 트리거
create or replace function public.qna_protect_question_fields()
returns trigger
language plpgsql
as $$
begin
  new.title := old.title;
  new.content := old.content;
  new.author_name := old.author_name;
  new.password_hash := old.password_hash;
  new.is_private := old.is_private;
  new.created_at := old.created_at;

  if new.answer_content is not null and new.answer_content <> '' then
    new.is_answered := true;
    if old.answer_content is null or new.answer_content <> old.answer_content then
      new.answered_at := now();
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_qna_protect_fields on public.qna_questions;
create trigger trg_qna_protect_fields
  before update on public.qna_questions
  for each row execute function public.qna_protect_question_fields();

-- ---------------------------------------------------------------------
-- 4. 공개용 RPC 함수 (일반 사용자는 이 함수들만 호출)
-- ---------------------------------------------------------------------

-- 4-1. 목록 조회 (비밀글은 제목만 노출, 본문/비밀번호는 절대 반환하지 않음)
create or replace function public.qna_list_questions(
  page_limit  int default 10,
  page_offset int default 0
)
returns table (
  id bigint,
  created_at timestamptz,
  title text,
  author_name text,
  is_private boolean,
  is_answered boolean,
  total_count bigint
)
language sql
security definer
set search_path = public
stable
as $$
  select
    q.id, q.created_at, q.title, q.author_name, q.is_private, q.is_answered,
    count(*) over() as total_count
  from public.qna_questions q
  order by q.id desc
  limit greatest(least(page_limit, 50), 1)
  offset greatest(page_offset, 0);
$$;

grant execute on function public.qna_list_questions(int, int) to anon, authenticated;

-- 4-2. 질문 작성 (비밀번호는 해시로만 저장, 답변 관련 컬럼은 서버가 강제로 초기값 사용)
create or replace function public.qna_create_question(
  p_title       text,
  p_content     text,
  p_author_name text,
  p_password    text,
  p_is_private  boolean default true
)
returns bigint
language plpgsql
security definer
set search_path = public
as $$
declare
  new_id bigint;
begin
  if p_password is null or char_length(p_password) < 4 then
    raise exception '비밀번호는 4자 이상 입력해주세요.';
  end if;

  insert into public.qna_questions (title, content, author_name, password_hash, is_private)
  values (
    trim(p_title),
    p_content,
    coalesce(nullif(trim(p_author_name), ''), '익명'),
    encode(sha256(convert_to(p_password, 'UTF8')), 'hex'),
    coalesce(p_is_private, true)
  )
  returning id into new_id;

  return new_id;
end;
$$;

grant execute on function public.qna_create_question(text, text, text, text, boolean) to anon, authenticated;

-- 4-3. 상세 조회 (비밀글은 비밀번호가 일치할 때만 본문/답변 반환)
create or replace function public.qna_get_detail(
  p_id       bigint,
  p_password text default null
)
returns table (
  id bigint,
  created_at timestamptz,
  title text,
  content text,
  author_name text,
  is_private boolean,
  is_answered boolean,
  answer_content text,
  answered_at timestamptz
)
language plpgsql
security definer
set search_path = public
as $$
declare
  r public.qna_questions;
begin
  select * into r from public.qna_questions q where q.id = p_id;

  if not found then
    raise exception '질문을 찾을 수 없습니다.';
  end if;

  if r.is_private and r.password_hash <> encode(sha256(convert_to(coalesce(p_password, ''), 'UTF8')), 'hex') then
    raise exception '비밀번호가 일치하지 않습니다.';
  end if;

  return query
  select r.id, r.created_at, r.title, r.content, r.author_name,
         r.is_private, r.is_answered, r.answer_content, r.answered_at;
end;
$$;

grant execute on function public.qna_get_detail(bigint, text) to anon, authenticated;

-- =====================================================================
-- 5. 운영자 계정 등록 방법 (SQL Editor 에서 아래 순서로 직접 실행)
-- =====================================================================
-- 1) Supabase 대시보드 → Authentication → Users → "Add user" 로 운영자 이메일/비밀번호 생성
-- 2) Authentication → Providers → Email → "Allow new users to sign up" 을 꺼서
--    누구나 회원가입해 로그인하는 것을 막아주세요. (관리자 페이지 보호를 위해 필수)
-- 3) 방금 만든 사용자의 UUID를 복사해 아래 문장을 실행:
--
--    insert into public.qna_admins (user_id, email)
--    values ('여기에-운영자-user-uuid', '운영자@example.com');
-- =====================================================================
