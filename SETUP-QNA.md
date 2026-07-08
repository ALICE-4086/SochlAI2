# 묻고 답하기 설정 방법

DB 스키마는 코드에서 자동으로 만들어지지 않습니다. 아래 순서대로 **딱 한 번**만 설정하면 됩니다.

## 1. 테이블/정책 생성

1. https://supabase.com/dashboard 접속 → 해당 프로젝트 선택
2. 좌측 메뉴 **SQL Editor** → New query
3. `supabase/qna_schema.sql` 파일 내용 전체를 복사해서 붙여넣고 **Run**

## 2. 운영자 계정 생성

1. 좌측 메뉴 **Authentication → Users → Add user** 에서 운영자 이메일/비밀번호로 계정 생성
2. **Authentication → Providers → Email** 에서 "Allow new users to sign up" 을 꺼주세요.
   (꺼두지 않으면 누구나 회원가입해서 admin.html에 로그인만은 될 수 있습니다 — 실제 답변 권한은 `qna_admins` 테이블에 없으면 막히지만, 안전하게 꺼두는 걸 권장합니다.)
3. 방금 만든 사용자를 클릭해서 **User UID**를 복사
4. SQL Editor에서 아래 실행 (본인 값으로 교체):

```sql
insert into public.qna_admins (user_id, email)
values ('복사한-user-uuid', '운영자@example.com');
```

## 3. 사용

- 일반 사용자: `qna.html` — 질문 작성(비밀글 선택 가능), 목록/상세 열람
- 운영자: `admin.html` — 로그인 후 질문 목록 확인 및 답변 작성/수정

## 참고

- `qna.html`, `admin.html` 모두 Supabase anon key를 코드에 그대로 넣어 사용합니다. 이 키는 공개되어도 되는 키이며(설계상 그렇게 만들어짐), 실제 접근 제어는 Supabase의 RLS(행 단위 보안)와 SECURITY DEFINER 함수로 처리됩니다.
- 비밀글 비밀번호는 DB에 SHA-256 해시로만 저장되고, 평문은 저장되지 않습니다.
- 답변은 `qna_admins`에 등록된 사용자만 작성/수정할 수 있습니다.
