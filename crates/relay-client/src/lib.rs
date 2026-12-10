//! lodelai-relay-client — 코어 ↔ 중계 서버 클라이언트 (U5, #57).
//!
//! 설계: protocol §3·§7, ADR 0006, #132(기기 공개키 배포). 경계(2026-10-23 합의):
//! - **lodelai-core 에 의존하지 않는다.** core(또는 앱)가 이 크레이트를 감싸 엔진의 `Relay` 를 구현한다.
//! - **나가는 쪽**: [`RelayClient::enqueue`] 가 [`Outgoing`] 을 받자마자 SQLite 영속 큐에 **동기로** 넣는다(실패는 `Err` 로 돌려준다).
//!   보낼 메시지는 넣는 순간 기기 키로 서명해 그 바이트를 그대로 재전송한다. 중복 제거 키:
//!   `Send`·`Rejected` = (종류, msg_id), `SenderStatus` = (종류, msg_id, state), `ChatRead`·`ChatAcknowledged` = msg_id 당 하나, `PresenceSet` = 마지막 값, `Publish`·`Unpublish` = slug 당 마지막 값.
//! - **들어오는 쪽**: `deliver` 를 재검증(서명·`device_id` 지문·`from` 주소 = 서명 기기의 사용자·`reply_to` 가 내가 보낸 것)한 뒤
//!   [`Inbound::Deliver`] 로 내준다. `delivered_ack` 는 core 가 저장한 뒤 [`AckHandle::ack`] 를 불러야 나간다(저장 전 ack = 크래시 때 유실).
//! - 기기 공개키는 `directory` 의 `devices` 로 받아 사용자별 TOFU 로 고정한다([`keys`]).
//! - 로컬 relay 자식 프로세스([`spawn`])와 기기 등록·기기 연결 코드([`register`])도 여기서 한다.

pub mod blobio;
pub mod conn;
pub mod duty_guard;
pub mod envelope;
pub mod files;
pub mod group_io;
pub mod groups;
pub mod history;
pub mod keys;
pub mod mls;
pub mod mls_blob;
pub mod mls_conn;
pub mod mls_rules;
pub mod mls_store;
pub mod outbox;
pub mod own_hold;
pub mod own_pace;
pub mod own_stream;
pub mod push_open;
pub mod register;
pub mod spawn;
pub mod tls;

use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use lodelai_crypto::DeviceKeys;
use lodelai_effects::{Clock, Rng};
use lodelai_protocol::states::{AbortReason, SenderViewState};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch, Notify};

pub use outbox::{Peer, Store, Trust};

/// 푸시 플랫폼([`RelayClient::push_register`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushPlatform {
    Apns,
    Fcm,
}

/// APNs 서버(개발 서명 앱은 `Sandbox`). FCM 은 늘 `Prod`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushEnv {
    Sandbox,
    Prod,
}

/// 받아진 푸시 등록(`push.ok`). `salt` 는 대화 값(HMAC) 열쇠라 비밀이 아니고, `key` 는 푸시 본문 봉인 열쇠라 키 저장소에만 둔다.
pub struct PushRegistration {
    pub salt: Vec<u8>,
    pub key: zeroize::Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for PushRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 키는 찍지 않는다.
        f.debug_struct("PushRegistration")
            .field("salt_len", &self.salt.len())
            .finish_non_exhaustive()
    }
}

/// 푸시 등록 req(`push<n>` — blob 대기표의 한 글자 머리와 겹치지 않는다).
static PUSH_REQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 조직 만들기 코드 거절 이유([`Error::SetupCodeRefused`], relay `reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupCodeRefusal {
    /// `setup_code_other_email` — 다른 이메일로 가입할 때만 쓸 수 있는 코드.
    OtherEmail,
    /// `setup_code_expired` — 기한이 지난 코드.
    Expired,
    /// `invite_other_email`(§7-44 ①, `invites/check` 404) — 다른 이메일 앞으로 걸린 초대 코드.
    InviteOtherEmail,
}

/// 이 크레이트의 오류.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("sqlite: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("메시지 형식: {0}")]
    Message(String),
    #[error("서명: {0}")]
    Crypto(#[from] lodelai_crypto::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("relay: {0}")]
    Relay(String),
    /// 서명된 `send` 프레임이 relay 프레임 상한(`WS_MAX_FRAME_BYTES`)을 넘는다(#315). 큐에 넣지 않았다 — 보내면 서버가
    /// 연결을 끊고 재접속 때 같은 바이트를 다시 보내 큐 맨 앞이 막힌다. 다시 시도해도 같으므로 호출자는 버린다.
    #[error("프레임 {bytes}바이트 > 상한 {max}")]
    FrameTooLarge { bytes: usize, max: usize },
    #[error("봉투: {0}")]
    Envelope(#[from] lodelai_crypto::EnvelopeError),
    /// MLS 저장(묶음 22 §8). 열쇠가 바뀜([`mls_store::MlsStoreError::KeyMismatch`] — Keychain 항목을 잃음)도 여기.
    #[error("MLS 저장: {0}")]
    MlsStore(#[from] mls_store::MlsStoreError),
    /// 기기 등록: 다른 기기로 이미 있는 사용자(아이디 충돌).
    #[error("이미 있는 사용자")]
    UserExists,
    /// hosted 가입: 이 기기가 그 서버에 다른 아이디로(또는 폐기된 채) 등록돼 있다 — 409 `device_taken`(#389).
    /// 가입 토큰은 쓰이지 않았다(다른 이메일로 다시 할 수 있다).
    #[error("이 기기는 그 서버에 다른 아이디로 등록돼 있다")]
    DeviceTaken,
    /// 기기 등록: 그 아이디의 기기가 relay 상한(기본 4대)에 닿았다 — 409 `too_many_devices`(묶음 16 §3a). 쓰지 않는 기기를
    /// 끊고 다시.
    #[error("기기 수 상한")]
    DeviceLimit,
    /// 그룹 보내기: 수신 기기(로컬 멤버 × 신뢰 기기)가 64 를 넘는다 — `too_many{devices}`(묶음 16 §3).
    #[error("그룹 수신 기기 {0}대 > 상한")]
    TooManyDevices(usize),
    /// 그룹 보내기: 빈 seq 를 다시 받지 못해 멤버 상태를 믿을 수 없다 — '그룹 정보를 다시 받아야 해요'(묶음 16 §3).
    #[error("그룹 상태를 다시 받아야 한다")]
    GroupStale,
    /// 그룹 보내기: 다음 멤버 변경이 확인 전 기기의 서명이라 적용을 멈춰 두었다 — 그 기기를 확인하면 풀린다(묶음 16 §3).
    #[error("확인 전 기기의 그룹 변경을 기다린다")]
    GroupWaitingTrust,
    /// 그룹 보내기: 모르는 그룹이거나 내가 지금 멤버가 아니다(묶음 16 §3).
    #[error("그룹 멤버가 아니다")]
    NotGroupMember,
    /// 그룹이 꺼져 있다(묶음 16 §3b — `GROUPS_ENABLED`·[`Config::groups`]). 그룹 주소·헤더 group·kind group 은 보내지 않는다.
    #[error("그룹 꺼짐")]
    GroupsOff,
    /// relay 에 닿지 않았거나 응답 없이 끊겼다(기기 폐기, #325). 폐기됐을 수도 있다 — 호출자는 사람에게 묻고 정한다.
    #[error("relay 에 닿지 않음")]
    Unreachable,
    /// 받는 임시 파일을 쓸 저장 공간이 없다(ENOSPC·EDQUOT, #1080) — 다시 받아도 같은 자리에서 막히므로 끊김과 가른다.
    #[error("저장 공간 없음")]
    NoSpace,
    /// [`RelayClient::trust_device`]: 모르는 기기(또는 그 사용자의 기기가 아님).
    #[error("모르는 기기")]
    UnknownDevice,
    /// [`conn::revoke_with_key`]: 운영자가 이 계정을 멈췄다(#845 ⑤). 서버엔 기기가 남아 있다 — 풀린 뒤 다시 해 볼 것(#1095).
    #[error("운영이 멈춘 계정")]
    AccountSuspended,
    /// hosted 가입: 코드가 틀렸거나 만료·폐기, 또는 가입 토큰이 없거나 만료·사용됨(#339).
    #[error("가입 코드·토큰이 맞지 않는다")]
    InvalidCode,
    /// [`RelayClient::revoke_other_device`]: 나중 기기가 먼저 기기를 등록 24시간 전에 지우려 했다(#339).
    #[error("아직 폐기할 수 없다(등록 24시간 전)")]
    TooEarly,
    /// 조직 관리자 동작을 relay 가 거절했다(관리자 아님·모르는 id·이름 규칙 밖·이름 겹침, #355).
    #[error("relay 가 거절")]
    Refused,
    /// 상한에 걸렸다 — 초대 발급 상한(#355) 또는 relay 의 IP 상한(429, #364). 잠시 뒤 다시.
    #[error("요청이 너무 잦음")]
    RateLimited,
    /// 팀 이름이 그 조직의 다른 팀과 겹친다(#355).
    #[error("같은 이름의 팀이 있다")]
    NameTaken,
    /// hosted 가입: 초대 토큰이 없거나 만료·사용됨·이메일 불일치(#355 — 사유를 가르지 않는다).
    #[error("초대 토큰이 맞지 않는다")]
    InvalidInvite,
    /// hosted 가입: 맞는 조직 만들기 코드인데 쓸 수 없다(relay 0.1.2 — 422 `{reason, email?, message}`). `email` 은 다른 이메일
    /// 전용일 때 relay 가 가린 꼴(`a***@d…`) 그대로 — 화면 문구에만 넣는다. 이유가 없거나 모르는 값이면 [`Error::InvalidInvite`].
    #[error("조직 만들기 코드를 쓸 수 없다({reason:?})")]
    SetupCodeRefused {
        reason: SetupCodeRefusal,
        email: Option<String>,
    },
    /// [`RelayClient::revoke_other_device`]: 이 기기 자신 — 로그아웃 경로로(#339).
    #[error("이 기기 자신")]
    ThisDevice,
    /// [`RelayClient::trust_device`]: 그 기기가 `pending` 이 아니다(지금 상태 동반).
    #[error("확인할 수 없는 상태: {0:?}")]
    NotPending(Trust),
    /// hosted 가입: 이 이메일은 이미 계정이 있다 — 조직을 만들거나 다른 초대로 들어갈 수 없고 그 계정에 기기 추가로만(묶음 18
    /// §1, 409 `account_exists`). 가입 토큰은 남아 있다.
    /// 그 계정(relay 409 본문 `account`) — 앱은 친 아이디가 아니라 이것으로 기기 추가 화면을 채운다.
    #[error("이미 계정이 있는 이메일")]
    AccountExists(register::ExistingAccount),
    /// 기기 등록: 사용자당 24시간 기기 등록 상한(#1179, 429 `device_add_limited`). `until` = 다시 되는 때(relay RFC 3339, 옛
    /// relay·형식 밖이면 `None`). 이메일 가입 상한([`Error::RateLimited`])과 다르다 — 기다리거나 내 기기를 정리한다.
    #[error("기기 등록 상한")]
    DeviceAddLimited { until: Option<String> },
    /// hosted 가입: 코드 없는 조직 만들기 속도 상한(묶음 18 §3, 429 `org_rate_limited`). 잠시 뒤 다시.
    #[error("조직 만들기가 너무 잦음")]
    OrgRateLimited,
    /// hosted 가입: relay 가 지금 새 조직을 받지 않는다(묶음 18 §3, 403 `org_create_closed`) — 초대로는 들어올 수 있다.
    #[error("새 조직을 받지 않음")]
    OrgCreateClosed,
    /// 원격 relay 설정 코드 등록(#364): 코드가 틀렸거나 끝났거나 5번 틀려 폐기됐다(relay 가 가르지 않는다, 401).
    #[error("설정 코드가 맞지 않음")]
    InvalidSetupCode,
    /// 원격 relay 설정 코드 등록(#364): 아이디가 `lodelai-relay bootstrap --admin` 과 다르다(400). 묶음 5 에서 없어진다.
    #[error("설정 코드의 관리자 아이디와 다름")]
    HandleMismatch,
    /// [`RelayClient::device_register`]: 그 아이디를 다른 사람이 쓴다(`error{handle_taken}`).
    #[error("이미 쓰는 아이디")]
    HandleTaken,
    /// 가입 메일: 처리방침 동의 판이 없거나 relay 의 지금 판과 다르다(422, 묶음 5) — 판을 다시 받아 다시 묻는다.
    #[error("처리방침 동의가 필요하다")]
    PrivacyRequired,
    /// 가입 메일: 이메일 형식(400, 묶음 5).
    #[error("이메일 형식")]
    InvalidEmail,
    /// 가입 메일: 메일 서비스 실패(503, 묶음 5).
    #[error("메일을 보내지 못함")]
    EmailUnavailable,
    /// 관리자가 0명이 된다(`error{last_admin}`, 묶음 5) — 다른 관리자를 먼저 세운다.
    #[error("마지막 관리자")]
    LastAdmin,
    /// 확인 안 된(잎 자격 없는) 기기라 관리자 동작을 못 한다(`error{device_unconfirmed}`, #737) — 기존 기기에서 이 기기를
    /// 확인하면 된다.
    #[error("확인 안 된 기기")]
    DeviceUnconfirmed,
    /// 메일 확인 끊기(#577 §3) 요청을 relay 가 거절했다(`error{recover_refused, reason, until?}` — 연결은 그대로). `reason` 은
    /// relay 값 그대로(trusted·no_older·cooldown·exhausted·not_scheduled·not_target·ended), `until` 은 cooldown·exhausted 만.
    #[error("메일 확인 끊기 거절: {reason}")]
    RecoverRefused {
        reason: String,
        until: Option<String>,
    },
}

/// 메일 확인 끊기 요청(#577 §4, [`RelayClient::recover`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recover {
    /// 걸기(pending 인 이 기기가 먼저 등록된 내 기기 전부를).
    Start,
    /// 건 쪽 취소.
    Cancel,
    /// 대상 쪽 막기.
    Block,
}

/// 누가 이 기기를 끊었나(`error{device_revoked, by}`, 묶음 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovedBy {
    /// 본인 다른 기기(또는 모름 — 묶음 5 전 relay).
    Device,
    /// 조직 관리자(남 기기 끊기·내보내기).
    Admin,
    /// 내가(이 기기든 내 다른 기기든) 조직을 나갔다(`member.leave`).
    Left,
    /// 내 새 기기가 메일 확인으로 이 기기를 끊었다(#577 §4 — 걸기 `at` 실행). 앱은 자동으로 지우지 않는다(진짜 주인일 수 있음).
    Recovery,
    /// 조직 관리자가 기기 바꾸는 중인 내 옛 기기(이 기기)만 끊었다(#737 `member.revoke_device` — 내보내기 아님). Recovery 와
    /// 같이 다룬다(자동 지움 없음).
    AdminDevice,
}

pub type Result<T> = std::result::Result<T, Error>;

/// `session.publish.project`(묶음 23 §5): `id` = 22자 base64url, `name` = 구분 이름(`회사/api`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishProject {
    pub id: String,
    pub name: String,
}

/// #845 둘째 ①: [`Outgoing::Publish`] 의 `audience` 안에서 친구 목록 id 를 사람 아이디와 가르는 앞 글자 — `#<list_id>`.
/// 사람 아이디는 `[a-z0-9]` 로 시작해 겹치지 않는다. 저장 꼴(아이디 배열)과 아웃박스 JSON 을 그대로 두려고 같은 배열에 싣는다.
pub const AUDIENCE_LIST_MARK: char = '#';

/// core → 서버로 나가는 것(와이어로 가는 것만). core 의 트랜잭셔널 아웃박스에 JSON 으로 저장된다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Outgoing {
    /// 서명 전 메시지(§3). `from.device_id` 는 이 크레이트가 자기 기기로 채우고 서명한다.
    Send {
        message: Value,
    },
    /// 첨부가 있는 메시지(묶음 15 §3, kind `chat`·`request`·`reply`). 파일마다 예약 → 암호화(새 FK·prefix) → PUT 을 마친 뒤
    /// 헤더 `blobs`·본문 `pt=json1`(`{text, files[]}`)로 봉투·서명·`send`. 실패는 [`Inbound::Nack`] — relay `quota` 면 `upload_quota`(F6), `storage_full` 이면 `upload_storage`(F7), 그 밖은 `upload_failed`(F8 등).
    /// 다시 보내기는 같은 값으로 다시 넣는다(새 예약·새 FK). `path` 는 올리는 동안 바뀌지 않아야 한다(바뀌면 실패).
    SendFiles {
        message: Value,
        attachments: Vec<OutFile>,
    },
    /// 그룹 멤버 변경(묶음 16 §3, kind `group`). 코어는 헤더(`to` = 그룹 주소·`group_op`·`subject?`·msg_id 등)와
    /// `body.text = {op, subject?, name?}`(name 은 create·rename)까지만 — `members`·`admins`·`base_seq` 와 수신 기기는 로컬 상태로
    /// 이 크레이트가 채운다. create 뒤 멤버마다 add 를 하나씩 넣는 것은 코어.
    GroupChange {
        message: Value,
    },
    /// 수신자가 발신자에게 알리는 상태(`status` 프레임).
    SenderStatus {
        msg_id: String,
        state: SenderViewState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        abort_reason: Option<AbortReason>,
        /// `state == failed` 일 때의 코드(#134, `bad_signature`·`unknown_delivery`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fail_reason: Option<String>,
        /// #1248 받는 쪽 에이전트가 오류로 못 답함 — aborted·turn_ended 에만 싣는다(relay 가 모르면 보낼 때 뺀다).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        agent_unavailable: bool,
    },
    /// 받은 chat 을 사람이 읽었다(`status read`, #308). 받는 쪽만 보낸다 — relay 가 발신자에게 중계만 한다.
    ChatRead {
        msg_id: String,
    },
    /// 받은 chat 에 '확인함'(`status acknowledged`, 묶음 14 B3). 받는 쪽만, msg_id 당 한 번.
    ChatAcknowledged {
        msg_id: String,
    },
    /// 접속 표시를 같은 조직에 보일지(`presence.set`, 묶음 14 B1). 마지막 값만 나간다.
    PresenceSet {
        share: bool,
    },
    /// 거절 상태(`status rejected`). 거절 **메시지**(kind=rejected)는 core 가 만들어 `Send` 로 넘긴다.
    Rejected {
        msg_id: String,
    },
    Publish {
        slug: String,
        grade: String,
        liveness: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        display: Option<String>,
        /// 세션 이름·폴더 이름(m1-spec §2) — 각각 normalize(폴더는 normalize_folder)를 통과한 값만. relay 가 같은 검사로
        /// 어긋나면 프레임 전체를 거부한다.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder: Option<String>,
        /// 턴 처리 중(A15, protocol `session.publish` `busy?`) — 참일 때만 싣고 쉼이면 뺀다.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        busy: bool,
        /// 공개 범위(묶음 20, PROTOCOL 6). `None` = 조직 전체(`audience` 를 싣지 않음 — relay 는 없음 = org), `Some` = 그
        /// 아이디들(1~256명, 같은 조직, 나 아님 — 어기면 relay 가 프레임 전체를 error{protocol}). publish 는 통째로 덮어쓰니
        /// 다시 보낼 때(재접속·liveness·busy) 늘 지금 범위를 싣는다.
        /// `#` 로 시작하는 항목은 친구 목록 id([`AUDIENCE_LIST_MARK`]) — 프레임의 `audience.lists` 로 나간다(사람 0명 + 목록만도 됨).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audience: Option<Vec<String>>,
        /// 그 세션의 프로젝트(묶음 23 §5, PROTOCOL 7) — 동료 쪽 묶음 키·구분 이름. 이름은 `normalize_project_name` 을 통과한
        /// 값만(어기면 relay 가 프레임 전체를 거부). 없으면 싣지 않는다.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<PublishProject>,
        /// 그 세션의 에이전트 종류(Codex C2, PROTOCOL 13, 꼴 `^[a-z][a-z0-9_]{0,23}$`) — 동료 쪽 이름 앞 마크. claude_code 는
        /// 싣지 않는다(없음 = claude_code, 그 세션의 프레임은 전과 같다).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        /// 주인 코어의 같은 이름 번호(관문 Y2, PROTOCOL 13, 1..=999) — 동료 쪽 이름 뒤 `#N`·list_sessions `no`. 표시용
        /// 주장일 뿐이다. 없으면 싣지 않는다(번호 없음·첫 질문 제목 세션).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        no: Option<u16>,
    },
    Unpublish {
        slug: String,
    },
    /// 내 표시 이름·팀 변경(`profile.update`, #326·#355). 없는 필드는 안 바꾼다. 큐 키는 필드마다(`profile.display`·
    /// `profile.teams`) — 한쪽이 다른 쪽의 마지막 값을 지우지 않게.
    ProfileUpdate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        display_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        teams: Option<Vec<String>>,
    },
}

/// 재검증 실패 사유. core 는 `failed(fail_reason)` 으로 기록하고 발신자에게 알린다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// 서명·지문·발신 주소 불일치, 또는 디렉터리를 새로 고쳐도 모르는 기기.
    BadSignature,
    /// `reply_to` 가 내가 보낸 메시지가 아니다.
    UnknownDelivery,
    /// 서명은 맞는데 봉투를 열 수 없다(형식 위반·인증 실패·모르는 `alg`·UTF-8 아님·kind 별 box/plain 위반, e2e-envelope §5).
    BadEnvelope,
    /// 그룹 글인데 보낸 사람(또는 나)이 로컬 멤버 상태의 지금 멤버가 아니다(묶음 16 §3 — 서버가 끼워 넣은 사람의 글은 버린다).
    NotGroupMember,
}

impl RejectReason {
    /// `FailReason` 코드(#134).
    pub fn code(self) -> &'static str {
        match self {
            Self::BadSignature => "bad_signature",
            Self::UnknownDelivery => "unknown_delivery",
            Self::BadEnvelope => "bad_envelope",
            Self::NotGroupMember => "not_group_member",
        }
    }
}

/// 보낼 첨부 하나(묶음 15). `name` 1~255 바이트, 평문 크기 ≤ `FILE_MAX_BYTES`, 메시지당 1~`FILES_PER_MESSAGE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutFile {
    pub path: std::path::PathBuf,
    pub name: String,
    /// 보낸 쪽 추정(참고만).
    pub mime: String,
    /// `full_text` = 긴 글 자동 파일(ADR 0009 §7a).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// 코어가 검사한 사본의 평문 SHA-256(소문자 hex). 있으면 암호화하며 다시 재서 다르면 그 보내기를 멈춘다(`upload_failed`)
    /// — 코어의 재해시와 여기서 다시 읽기 사이의 틈을 닫는다(묶음 15 QA 🟢).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// 그림의 보이는 방향 크기(#612) — 봉투 `files[].w·h` 로 싣는다(봉투 안 참고 칸, 판 안 올림). 그림이 아니면 없음.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_px: Option<(u32, u32)>,
}

/// 그룹 로컬 상태(묶음 16 §3) — core 표시용.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupState {
    pub name: String,
    /// 지금 멤버(사람 주소, 들어온 순).
    pub members: Vec<String>,
    pub admins: Vec<String>,
    pub seq: u64,
    pub stale: bool,
    /// 확인 대기 기기 서명으로 멈춘 변경의 서명자 주소(`GroupWaitingTrust`, 화면 '{이름}님의 새 기기를 확인해야 계속돼요').
    pub waiting_trust: Option<String>,
    /// held 기기 서명이라 건너뛴 변경 수(§3a ⑤, 화면 '확인 안 된 변경 n건').
    pub unconfirmed_changes: u32,
    /// 이 기기의 그룹 상태가 시작된 seq(만들기·나를 더한 add·snapshot) — 그 앞 대화는 없다('이전 대화는 보이지 않아요').
    pub joined_seq: u64,
    /// §7-47: 나를 넣은 add 를 낸 기기가 알려 준 '들기 전 글이 있었다'(이 joined_seq 에 처음 온 값). 아직 안 왔거나 옛 앱이 넣었으면
    /// `None` — 화면이 지금 짐작을 쓴다.
    pub history_hidden: Option<bool>,
}

/// 받은 첨부 하나의 결과(묶음 15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachmentOutcome {
    /// 풀어서 `path`(relay-client 의 `blobs-in/`, 코어 `files/` 와 같은 볼륨)에 두었다. 코어가 옮긴다(rename) — relay-client 는
    /// 넘긴 뒤 이 파일을 지우지 않는다.
    Received { path: std::path::PathBuf, size: u64 },
    /// 받을 수 없다. 다시 시도하지 않는다.
    Failed(AttachmentFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentFailure {
    /// relay 에 없다(만료·거둠·인가 없음 — relay 가 가르지 않는다).
    Unavailable,
    /// 받은 바이트의 해시·AEAD 가 틀림(F9 — 발신자에게 알리지 않음).
    BadFile,
    /// 받는 파일을 쓸 저장 공간이 없다(#1080). relay 의 것은 그대로다(받았다고 알리지 않는다).
    Storage,
}

/// relay 가 판이 맞지 않아 hello 를 거절했다(`error{version_unsupported, min, max}`, 묶음 26 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionMismatch {
    /// 내 판 < min, 또는 min·max 가 없거나 숫자가 아님 — 이 앱을 업데이트해야 한다. 이 프로세스에서는 다시 붙지 않는다.
    AppOutdated,
    /// 내 판 > max — relay 가 옛 판이다. [`Config::version_retry`] 마다 한 번 다시 붙어 본다.
    ServerOutdated,
}

/// 보낸 메시지가 기다리는 까닭([`RelayClient::send_waits`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendWaitReason {
    /// 그 그룹에 다른 사람의 변경(Commit)이 확정을 기다린다(relay `stale_epoch` — 확정되면 곧바로 나간다).
    GroupChange,
    /// 그 그룹에 다시 드는 중이 물러서 있다(다시 들기 실패 뒤 기다림).
    GroupRejoin,
    /// 1:1·내 기기 대화를 여는 중이 물러서 있다(상대 기기가 아직 KeyPackage 를 올리지 않음 등).
    Opening,
    /// 내 KeyPackage 가져오기가 relay 상한(`rate_limited`)에 걸려 [`SendWait::until`] 까지 물러서 있다(0.2.5 다시 보기). 그룹
    /// 변경·1:1 열기 어느 쪽이든 — 상대 탓이 아니라 내 보내기 상한이다.
    RateLimited,
    /// 내 기기 대화 첫 글이 내 다른 기기를 기다린다 — 그 기기가 확인 전(`pending`). 사람이 할 일이 있는 쪽.
    /// [`SendWait::device`] 에 그 기기.
    OwnDeviceUnconfirmed,
    /// 내 기기 대화 첫 글이 내 다른 기기를 기다린다 — 그 기기는 확인됐는데 잎 자격이 아직 디렉터리에 없다.
    /// [`SendWait::device`] 에 그 기기.
    OwnDeviceNotReady,
    /// 이 기기가 아직 승인 전(내 뿌리 사슬 밖)이라 보내기를 모두 멈췄다(#888) — 내 다른 기기에서 이 기기를 확인하면 간다.
    ThisDeviceUnconfirmed,
}

/// 기다리는 보낸 메시지 하나.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendWait {
    pub msg_id: String,
    /// 받는 쪽(1:1 은 사용자, 그룹은 `+gid`).
    pub to: String,
    pub reason: SendWaitReason,
    /// [`SendWaitReason::RateLimited`] 면 다시 될 시각(unix ms, relay 시각). 그 밖·모르면 `None`.
    pub until: Option<i64>,
    /// [`SendWaitReason::OwnDeviceUnconfirmed`]·[`SendWaitReason::OwnDeviceNotReady`] 면 기다리는 내 기기의 device_id.
    /// 그 밖은 `None`.
    pub device: Option<String>,
}

/// 서버 → core.
#[derive(Debug)]
pub enum Inbound {
    /// 판이 맞지 않아 relay 가 받지 않는다(묶음 26 §6). 다음 [`Inbound::Ready`] 까지 그 상태다.
    /// 둘째 값은 relay 가 받는 가장 높은 판(`error{version_unsupported}` 의 `max`, 판 범위 헤더 없는 relay 의 서명 실패면
    /// 7 — 29 §3 판 기록). 모르면 `None`.
    VersionUnsupported(VersionMismatch, Option<u32>),
    /// 인증 끝. `pending` 은 서버가 쌓아 둔 수(참고값). `admin` 은 원격 relay 에서 내가 조직 관리자인가(묶음 5 — 화면
    /// 가르기용, 권한은 relay 가 따로 본다). 로컬 relay 는 언제나 `false`(관리자는 relay 를 띄운 주인 앱).
    /// `groups` 는 이 relay 가 그룹을 쓰나(22 §12-30 `Lodelai-Features`) — 줄이 없으면 모름 `None`.
    Ready {
        server: String,
        pending: u64,
        admin: bool,
        groups: Option<bool>,
        /// 이 relay 가 받는 가장 높은 판(29 §3) — 101 의 판 범위 헤더, 없으면 healthz 의 것. 둘 다 없으면 `None`.
        protocol_max: Option<u32>,
        /// 이 relay 가 내 기기 맞추기(own_*, #870·#872)를 받나 — 101 의 `Lodelai-Features` 에 `own_control`. 터널이 헤더를
        /// 지웠으면 `false`(그 기능을 켜지 않는다).
        own: bool,
        /// 이 relay 가 프로필 기본 이미지(#874 look)를 받나 — 기능 표시 `look` 이나 판 ≥ 16 이라 hello.look 을 실은 연결.
        /// 아니면 profile.update.look 을 보내지 않는다(옛 relay 는 모르는 칸을 거절).
        look: bool,
        /// 이번에 붙을 때 버린 look 프레임 수(#874 §9) — 고른 뒤 나가기 전에 끊긴 바꾸기. 코어는 0 보다 크면 실패 한 줄을 낸다.
        look_dropped: u32,
        /// 이 relay 가 연락처(#845 link.*)를 아나 — 기능 표시 `contacts` 나 판 ≥ 16 이라 hello.contacts 를 실은 연결.
        contacts: bool,
        /// 이 relay 가 가입 뒤 조직 옮기기(#845 §7-46 org.code.check·org.join·org.create)를 아나 — 기능 표시 `org_move` 만.
        org_move: bool,
        /// 이 relay 가 조직 나가기(#877 `org.leave` — 개인 공간으로 옮김)를 아나 — 기능 표시 `org_leave` 만.
        org_leave: bool,
        /// 이 relay 는 관리자 내보내기(`member.remove`)가 그 사람을 개인 공간으로 옮긴다(#1161 — 계정·기기 그대로) — 기능 표시
        /// `member_remove_keeps` 만. 거짓이면(옛 relay·개인 공간 가입을 닫은 서버) 내보내면 그 사람 기기가 끊긴다.
        member_remove_keeps: bool,
        /// #1550 이 relay 는 조직 만들기에 코드가 있어야 한다 — 기능 표시 `org_create_code` 만. 거짓이면(옛 relay·로컬·열린
        /// 서버) 코드 없이 보내 보고 답으로.
        org_create_code: bool,
        /// 이 relay 가 조직 고유색(`org.update{color}`)을 아나 — 기능 표시 `org_color` 만.
        org_color: bool,
        /// #845 둘째 — 기능 표시 `lists`.
        lists: bool,
        /// 이 relay 가 차단 풀기(`link.unblock`, 관문 A6)를 아나 — 기능 표시 `link_unblock` 만.
        link_unblock: bool,
        /// 이 relay 가 들어가는 중(수락한) 그룹 초대 거절을 받나(#1977) — 기능 표시 `group_invite_cancel` 만.
        group_invite_cancel: bool,
        /// #1470 이 relay 가 반응 글의 깨울 사람 칸(`wake`)을 아나 — 기능 표시 `push_wake` 만. 아니면 칸 없이 보낸다.
        push_wake: bool,
        /// #923 이 relay 가 사람 막기(`link.block`)와 디렉터리 `blocked`(내가 막은 사람 전부 — 정본)를 아나 — 기능 표시
        /// `link_block`. 참이면 hello 에 `blocks` 를 실었다.
        link_block: bool,
        /// #923 이 relay 가 신고(`report`)를 받나 — 기능 표시 `report` 만.
        report: bool,
        /// #845 둘째 — 기능 표시 `org_external`.
        org_external: bool,
        /// #845 둘째 — 기능 표시 `org_external_preview`.
        org_external_preview: bool,
        /// 이 relay 가 계정 단위 음소거(#845 §7-56)를 아나 — 기능 표시 `mutes` 나 판 ≥ 16 이라 hello.mutes 를 실은 연결.
        /// 참이면 디렉터리 `mutes` 가 정본이고 [`LinkAct::Mute`] 를 보낼 수 있다.
        mutes: bool,
        /// 이 relay 가 `push.register.off`(#845 §7-55 알림 갈래 끄기)를 받나 — 기능 표시 `push_prefs`.
        push_prefs: bool,
        /// 이 relay 가 휴대폰 알림을 보낼 수 있나(APNs·FCM 설정) — 기능 표시 `push`. 자체 서버는 거짓(server-choice-mobile §3).
        push: bool,
        /// #2229 붙을 때 이 기기의 푸시 토큰 행이 relay 에 있나(ready.push_token). `Some(false)` = relay 가 지웠다(맞지 않는
        /// 토큰, #2227) — 앱은 등록 지문을 비우고 한 번 다시 등록한다. 기능 표시 `push_token` 이 없는 relay·알림 없는 relay 는 `None`.
        push_token: Option<bool>,
        /// 이 relay 가 계정 단위 대화 고정(#880)을 아나 — 기능 표시 `pins`. 참이면 디렉터리 `pins` 가 정본이고
        /// [`LinkAct::Pin`] 을 보낼 수 있다.
        pins: bool,
        /// #961 이 relay 가 세션 liveness `live:next_turn` 을 받나 — 기능 표시 `next_turn`(이 연결은 hello.next_turn 을 실었다).
        /// 참일 때만 `session.publish` 에 그 값을 싣는다(아니면 지금처럼 `dead`).
        next_turn: bool,
    },
    /// #880 `pin.set` 이 거절됐다(`error{quota|protocol, ref}`) — 코어는 relay 목록(마지막 디렉터리)으로 되돌린다.
    PinRefused { code: String },
    /// 헤더로는 몰랐는데(`Ready.groups = None`) relay 가 그룹 시작을 `unroutable` 로 거절했다 — 이 relay 는 그룹을 쓰지 않는다
    /// (22 §12-30). 다음 [`Inbound::Ready`] 의 `groups` 가 다시 정한다.
    GroupsOff,
    /// #1586 붙을 때마다 [`Inbound::Ready`] 바로 앞: 참이면 101 에 판·기능 헤더가 다 있지 않았고 `GET /v1/info` 도 못 읽었다
    /// (앞단 프록시·터널이 헤더를 지운 서버 — 기능은 꺼진 채로 붙는다). `/v1/info` 가 404 인 옛 relay 는 거짓.
    /// 코어는 `EvAccount.relay_info_missing` 으로 알린다(조용히 끄지 않기).
    RelayInfoMissing(bool),
    /// #1517 relay 가 시킨 `remove_device` 를 하지 않고 버렸다 — 그 기기가 내 디렉터리로 산 기기이거나(`Live`), 디렉터리 답이
    /// 없어 확인하지 못했다(`NoAnswer`). 같은 (그룹, 대상, 까닭)에 한 번만 온다. 코어는 감사 줄만 남긴다(사람이 할 것이 없다).
    DutyRefused {
        group: String,
        subject: String,
        why: duty_guard::Refused,
    },
    /// 재검증을 통과하고 봉투를 연 메시지. `body` 는 `{enc: plain, text}` 로 바꿔 넘긴다(코어는 평문만 본다, e2e-envelope §5).
    /// 첨부가 있으면(묶음 15 `pt=json1`) `body.files = [{idx, blob_id, name, mime, size, role?}]` 를 더한다(키·해시는 relay-client
    /// 안에만). 파일은 뒤에서 받아 [`Inbound::Attachment`] 로 하나씩 온다(이 Deliver 뒤). core 가 저장한 뒤 `ack.ack()`.
    Deliver { message: Value, ack: AckHandle },
    /// 그룹 변경을 적용했다(묶음 16 §3) — 순서대로 하나씩. `state` 는 적용 뒤 상태.
    GroupUpdate {
        gid: String,
        seq: u64,
        op: String,
        actor: String,
        subject: Option<String>,
        state: GroupState,
    },
    /// 빈 seq 를 다시 받지 못했다 — 그 그룹 보내기를 막는다('그룹 정보를 다시 받아야 해요').
    GroupStale { gid: String },
    /// 내 프로필 사진 올리기를 relay 가 거절했다(묶음 15 B9 — [`RelayClient::set_avatar`]). `reason` 은 relay `error.code`
    /// (`rate_limited`·`storage_full`·`protocol` 등) 또는 PUT 상태(`put_400`). 그 행은 큐에서 뺐다. 성공은 directory.update 의
    /// 내 `people[].avatar` 로 안다.
    AvatarFailed {
        reason: String,
        /// 조직 사진(#554 — [`RelayClient::set_org_avatar`]). 관리자가 아니게 된 거절은 예약 `protocol`·PUT `put_403`.
        org: bool,
    },
    /// 받은 메시지의 첨부 하나(묶음 15). 같은 (msg_id, idx) 는 한 번만.
    Attachment {
        msg_id: String,
        idx: u32,
        blob_id: String,
        outcome: AttachmentOutcome,
    },
    /// 서명·봉투는 맞지만 확인하지 않은(`pending`·`revoked`) 기기에서 왔다(#313 결정 c). 본문은 평문으로 열어 넘기지만 core 는
    /// 보류(`held`)로 저장하고 세션에 넣지 않는다. 그 기기를 확인하면 평소 흐름으로.
    Held { message: Value, ack: AckHandle },
    /// 봉투에 이 기기 앞 항목이 없다. `body` 는 `{enc: plain, text: ""}`, 헤더는 그대로. core 는 `unreadable` 로 저장하고 ack 한다.
    Unreadable { message: Value, ack: AckHandle },
    /// 재검증 실패. UI 에 올리지 않는다. core 가 기록한 뒤 `ack.ack()`(안 하면 서버가 다시 보낸다).
    Rejected {
        msg_id: String,
        reason: RejectReason,
        message: Value,
        ack: AckHandle,
    },
    /// 상대 당사자의 상태 보고.
    Status {
        msg_id: String,
        state: String,
        abort_reason: Option<String>,
        fail_reason: Option<String>,
        at: String,
        /// 그룹 글에서 보낸 멤버 주소(묶음 16 §4, relay 가 채움 — 코어가 멤버 대조). 1:1 이면 없음.
        by: Option<String>,
        /// #1248 받는 쪽 에이전트가 오류로 못 답함(`status.agent_unavailable`).
        agent_unavailable: bool,
    },
    /// 내 `send` 가 서버에 저장됐다(`server_ack`).
    Ack { msg_id: String },
    /// 서버가 거부했다(`server_nack`). 다시 보내지 않는다. `until` 은 `rate_limited`(KeyPackage 가져오기 상한으로 끝냄)일 때
    /// 다시 될 시각(relay `until`, RFC 3339 — 0.2.5 다시 보기). 그 밖·모르면 `None`.
    Nack {
        msg_id: String,
        reason: String,
        until: Option<String>,
    },
    /// 디렉터리 전체(캐시도 갱신됨).
    Directory(Value),
    /// 이미 아는 사람에게 새 기기가 나타났다 — `pending`(사람 확인 전, 감싸지 않음). 같은 변화가 [`Inbound::DeviceTrust`] 로도 온다.
    NewDevice { user: String, device_id: String },
    /// 상대 기기의 신뢰 상태가 생기거나 바뀌었다(첫 대화 trusted·새 기기 pending·사라짐 revoked). 사람 확인은
    /// [`RelayClient::trust_device`] 가 돌려준다(이 이벤트로 오지 않는다).
    DeviceTrust(Peer),
    /// 디렉터리 항목의 공개키가 `device_id` 지문과 맞지 않아 버렸다(반신뢰 서버의 키 끼워 넣기).
    KeyMismatch { user: String, device_id: String },
    /// 그 사람의 뿌리 기기가 바뀌었다(묶음 22 §2c — 사슬이 끊김). 멈추지 않고, 그 사람 대화마다 조용한 기록 줄 하나.
    /// `root` = 새 뿌리 device_id(지문은 [`register::fingerprint_of`]).
    RootChanged { user: String, root: String },
    /// #1516 내 기기 그룹 변경 반영을 쥐었다·쥔 채 본 모습이 달라졌다(`held` 있음)·풀렸다(없음). `fresh` = 새로 쥠(알림 한 번).
    /// 지금 상태는 [`RelayClient::devices_held`]. 이 뒤에 같은 디렉터리의 [`Inbound::Directory`] 가 온다.
    OwnDevicesHeld {
        held: Option<own_hold::Held>,
        fresh: bool,
    },
    /// 메일 확인 끊기로 끊긴 내 옛 기기의 폐기 증명에 이 기기가 서명해 보냈다(#1479 뒤늦은 증명) — 감사 줄용.
    LateProofSigned { device_id: String },
    /// relay 가 이 접속 때 밀려 있던 것(글·Handshake)을 다 내보냈다(#1546 `backlog_done` — 기능 표시가 있는 relay 만, 접속마다
    /// 한 번). 앞선 프레임을 차례로 처리한 뒤에 온다 — 그 뒤 오는 것은 실시간이다. 잠깐 붙었다 떼는 쪽이 이것을 보고 끊는다.
    BacklogDone,
    /// 1:1(pair)에 상대 `user` 의 새 잎이 들었다(Add·external commit, g025g 0.2.5) — 그 전에 보내 기기 바뀜으로 돌아온 글을
    /// 같은 msg_id 로 다시 보낼 때다.
    RecipientRejoined { user: String },
    /// MLS 대화가 막혔거나(`Some`) 풀렸다(`None`)(묶음 22 §9 — 코어가 `EvConversationSync` 로). `conversation` = 상대 사람 주소
    /// (pair) 또는 내 주소(self). 접속 때 막힌 대화는 다시 온다.
    /// #845 ④-c 그룹 초대를 수락해 들이기를 기다리는 사람(`groups.items[].joining`) — 멤버 기기가 들인다(초대한 사람 기기 먼저,
    /// 다른 멤버는 본 지 1분 뒤). 그 그룹 줄에 joining 이 있을 때마다(접속·바뀜) 온다. `group` = 그룹 주소.
    GroupJoining { group: String, people: Vec<String> },
    /// #846 ①: 내가(사람) 멤버인 그룹(relay `groups`) 중 이 기기에 MLS 그룹이 아직 없는 것(gid) — 새 기기가 승인된 뒤 내 다른
    /// 기기의 duty Add 를 기다리는 동안. relay `groups` 를 받은 뒤 바뀔 때만 온다(비면 다 들었다). 코어가 수를 센다(오래 안 드는
    /// gid 는 거둔 뒤 다시 세지 않게 — 설계 리뷰).
    GroupsJoining { missing: Vec<String> },
    /// §7-57 덧 1: relay 가 준 그룹 멤버·joining 의 가입 표시 이름(`groups.items[].members_display`, (사람 주소, 이름)) — 칸이 있는
    /// 그룹 줄마다(접속·바뀜) 그 그룹 전부. 코어는 디렉터리·지난 사람에 없을 때만 쓴다. E2E 본문의 자기 주장 이름이 아니다.
    GroupMemberNames {
        group: String,
        names: Vec<(String, String)>,
    },
    ConversationSync {
        conversation: String,
        state: Option<mls_store::GroupState>,
        /// 막힌 동안 열지 못하고 버린 응용 메시지가 처음 온 때(ms, §12-23 ③). 풀림(`None`)에도 실린다 — 화면 '이때부터 받지 못한
        /// 글' 줄.
        lost_since: Option<i64>,
    },
    /// relay 가 알린 그룹 관리자 줄(§12-20 `group_alert` — 서명 없는 서버 주장). 상태를 바꾸지 않고 코어가 기록 줄로 남긴다.
    GroupAlert(lodelai_protocol::generated::ws::GroupAlert),
    /// 내가 보낸 사람 op 그룹 변경의 확정 기다림(§12-27 ⓒ). `change_id` = 그 변경을 처음 보낸 group 메시지의 msg_id(다시
    /// 봉인해도 그대로). 봉인할 때 `Waiting`, 무효면 `Retry`, 확정이면 `Final`(seq 있음 — 같은 확정의 `GroupUpdate` 보다 먼저).
    GroupChangePending {
        change_id: String,
        pending: ChangePending,
        seq: Option<u64>,
    },
    /// 연결이 끊겼다. 클라이언트가 다시 붙는다.
    Disconnected,
    /// 동료가 그 대화 입력칸에 쓰는 중·멈춤(S→C `typing`, 묶음 36 #613). `from` 은 relay 가 채운 사람 주소, `group` 이 있으면
    /// 그 그룹 대화(없으면 `from` 과의 1:1). 저장하지 않는다 — 6초 만료는 코어가 쥔다.
    Typing {
        from: String,
        group: Option<String>,
        on: bool,
    },
    /// 내 다른 기기가 흘린 것(S→C `own_stream`, #870) — 풀어 재생 창을 지난 평문. 풀렸다는 것은 self 그룹 잎이라는 것까지만
    /// 뜻한다 — 확인 끝난 내 기기인지는 코어가 본다. 저장하지 않는다.
    OwnStream { from_device: String, data: Vec<u8> },
    /// 내 계정에 현황을 받는 휴대폰이 있나(S→C `own_live.want{on}`, #882) — 접속 뒤 한 번 + 바뀔 때. 참일 때만 맥이
    /// [`RelayClient::own_live`] 를 보낸다(받는 사람이 없으면 숫자 메타를 relay 에 보내지 않는다).
    OwnLiveWant {
        on: bool,
        /// #1104 그중 에이전트 줄을 그리는 휴대폰이 있나(`own_live.want.items`, relay 가 `own_live_items` 를 알 때만 참) —
        /// 참일 때만 [`conn::OwnLive::items`] 를 채운다.
        items: bool,
    },
    /// 다른 내 기기가 이 기기를 계정에서 끊었다(`error{device_revoked}`, #339). 연결 루프는 끝났고 다시 접속하지 않는다.
    /// 앱은 #325 로그아웃의 로컬 지움을 그대로 한다.
    /// `at` = relay 가 끊은 시각(RFC 3339, 실렸을 때만 — 관문 🟡-10).
    RemovedFromAccount { by: RemovedBy, at: Option<String> },
    /// 운영자가 이 계정을 멈췄다(`error{account_suspended, until?}`, #845). 연결 루프는 보통 물러섬을 멈추고 `until`(RFC 3339,
    /// 읽히는 값만)에, 없으면 [`Config::suspend_retry`] 마다 다시 붙어 본다. 키·데이터·큐는 그대로 — 풀린 다음 `Ready` 로 이어진다.
    AccountSuspended { until: Option<String> },
    /// relay 가 이 기기의 인증(auth)을 연달아 거절했다(#1171 — 3번 이상 + [`Config::reject_grace`]). 모르는 기기인지 서명이 안
    /// 맞는지는 가를 수 없다(relay 가 같은 오류로 답한다). 연결 루프는 멈추지 않고 [`Config::version_retry`] 마다 다시 붙어
    /// 본다 — 키·데이터·큐는 그대로, relay 가 돌아오면 다음 `Ready` 로 풀린다. 한 연속에 한 번만 온다.
    AuthRejected,
    /// 이 기기를 끊으려는 메일 확인 끊기가 걸려 있다(#577 §4 `device.recover_against` — 걸린 동안 인증 직후마다 다시 온다).
    /// `requester` = 건 새 기기의 device_id, `at` = 이 기기가 끊길 시각.
    RecoverAgainst { at: String, requester: String },
    /// 그 걸기가 끝났다(`device.recover_against_ended{reason}` — blocked·canceled·certified).
    RecoverAgainstEnded { reason: String },
}

/// [`Inbound::GroupChangePending`] 의 단계(§12-27 ⓒ — 화면 `EvGroupChange.pending`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangePending {
    /// 다른 동료가 받기를 기다림.
    Waiting,
    /// 무효 — 기기가 다시 보낸다.
    Retry,
    /// 확정.
    Final,
}

/// `delivered_ack` 를 보낼 권리. core 가 메시지를 저장한 **뒤** 부른다. 부르지 않고 버리면 서버가 다음 접속 때 다시 보낸다.
#[derive(Debug)]
pub struct AckHandle {
    msg_id: String,
    tx: mpsc::UnboundedSender<String>,
}

impl AckHandle {
    pub fn msg_id(&self) -> &str {
        &self.msg_id
    }

    pub fn ack(self) {
        let _ = self.tx.send(self.msg_id);
    }
}

/// [`RelayClient::device_register`] 의 결과(`device.registered`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRegistered {
    pub user: String,
    pub device_id: String,
}

/// 기기 등록 요청 하나: 연결 코드와 응답 자리.
pub(crate) type RegisterRequest = (String, oneshot::Sender<Result<DeviceRegistered>>);

/// 연결 설정.
#[derive(Clone)]
pub struct Config {
    /// `ws://127.0.0.1:<port>/v1/ws`(같은 맥 로컬 relay) 또는 `wss://<도메인>/v1/ws`(원격 relay, #364). `ws://` 는 로컬만
    /// 받는다([`tls::target`]).
    pub ws_url: String,
    /// challenge 서명에 들어가는 서버 이름(주소의 `@<server>`).
    pub server_name: String,
    pub user: String,
    pub keys: DeviceKeys,
    /// 앱 ping 간격 — 기본 10초(#1033, relay 의 서버 ping `WS_PING_INTERVAL_S` 30초와 따로).
    pub ping_interval: Duration,
    /// 이만큼 서버에서 아무 프레임도 안 오면 끊고 다시 접속한다(서버도 30초마다 `ping`).
    pub idle_timeout: Duration,
    /// 내 `ping` 뒤 이만큼 아무 프레임도 안 오면 끊고 다시 접속한다(서버는 `ping` 에 곧바로 `pong`). 멈춘 relay 를
    /// `idle_timeout`(60~120초)보다 빨리 — 최악 `ping_interval` + 이것(기본 15초) — 알아챈다. 즉시 탐침([`RelayClient::probe`])은 이것만.
    pub pong_timeout: Duration,
    /// 큐에서 꺼내 보내는 최소 간격. relay rate limit(20/s, 넘으면 연결을 끊음)보다 충분히 느리게.
    pub send_interval: Duration,
    /// 재접속 백오프 상한.
    pub backoff_max: Duration,
    /// relay 가 옛 판이라 hello 를 거절했을 때(`version_unsupported`, 내 판 > max) 다시 붙어 보는 간격(묶음 26 §6 — 15분).
    pub version_retry: Duration,
    /// 인증 거절이 연달아 와도 첫 거절부터 이만큼은 보통 물러섬으로 다시 붙는다(#1171 — 30초). 지나면 `version_retry` 마다.
    pub reject_grace: Duration,
    /// 이 계정이 시작 때 이미 relay 에 등록돼 있었나(기본 참). 거짓이면(로컬 relay 의 「연결 대기」 멤버 기기 — 주인 승인 전엔
    /// 접속마다 auth 거절이 온다) 이 클라이언트가 `ready` 를 한 번 받기 전의 인증 거절은 세지 않고 보통 물러섬으로 다시 붙는다(#1171).
    pub registered: bool,
    /// 계정이 멈췄을 때(`account_suspended`, #845) 기한을 모르면 다시 붙어 보는 간격(15분).
    pub suspend_retry: Duration,
    /// 멈춘 계정의 기한까지 기다림의 바닥(30초, §7-13 — 시계가 앞서 기한이 지난 값이어도 빠른 고리 없이).
    pub suspend_floor: Duration,
    /// 모르는 기기에서 온 `deliver` 를 디렉터리 새로고침까지 기다리는 시간.
    pub unknown_device_wait: Duration,
    /// 첨부 임시 폴더(묶음 15): `out/`(올릴 암호문)·`in/`(받아 푼 파일 — [`AttachmentOutcome::Received`] 의 경로, 코어가 옮긴다).
    /// 코어 `files/` 와 같은 볼륨이어야 옮기기가 rename 이 된다. 제품은 앱 데이터 폴더 아래를 넘긴다 — 없으면
    /// [`RelayClient::start`] 가 큐 DB 옆 `blobs/`(앱 데이터 폴더), `start_with_store`(시험)만 임시 폴더. 폴더 0700·파일 0600.
    pub files_dir: Option<std::path::PathBuf>,
    /// 그룹 변경 빈 칸을 이만큼 기다리면 `groups.replay`, 또 이만큼이면 stale(묶음 16 §3 — 30초).
    pub group_gap_wait: Duration,
    /// 보낸 `send` 에 ack·nack·ref 있는 error 가 이만큼 안 오면 끊고 다시 접속해 같은 msg_id 를 다시 보낸다(#537 — 30초,
    /// relay 는 같은 발신자의 같은 msg_id 를 멱등 ack). 연달아면 재접속 백오프를 탄다.
    pub send_ack_wait: Duration,
    /// 다시 들기의 `group_info.get` 답을 이만큼 기다린다(30초). 넘으면 물러섰다 다시 묻는다 — 그동안 그 행은 자기 대상만
    /// 막는다(#2225).
    pub group_info_wait: Duration,
    /// 폐기·나가기를 받은 뒤 그때 큐에 있던 행이 이만큼 한 칸도 줄지 않으면(막힌 맨 앞) 남은 것을 두고 보낸다(#1087 — 3초,
    /// 요청자 10초 안).
    pub revoke_flush_wait: Duration,
    /// 그룹(묶음 16 §3b — 기본 `GROUPS_ENABLED`, 시험만 켬). 꺼지면 그룹으로 보내기 전에 막고([`Error::GroupsOff`]), 받은
    /// kind group·그룹 맥락 메시지는 저장하지 않고 버린다(감사 한 줄 — 꺼진 relay 는 보내지 않지만 반신뢰).
    pub groups: bool,
    /// MLS 저장(`mls_*`) 값 열쇠 32 B(묶음 22 §8 — Keychain 의 그 프로필 슬롯). [`RelayClient::start`] 가 큐 DB 와 같은 파일에
    /// [`mls_store::MlsStore`] 를 연다.
    pub mls_store_key: zeroize::Zeroizing<[u8; 32]>,
    /// 보통 KeyPackage 를 이만큼까지 둔다(§3 — 기본 [`mls_conn::KP_TARGET`] 100). 시험은 작게.
    pub key_package_target: usize,
    /// 주기 Update(§7): 내 응용 메시지 이만큼마다(기본 100). 시험은 작게.
    pub update_every_msgs: u64,
    /// 주기 Update 때를 보는 간격(기본 10분). 시험은 짧게.
    pub update_check: Duration,
    /// 새 기기(§7): 잎 자격을 얻은 뒤 이만큼(기본 30분 — duty 최악 지연) 지나도 들지 못한 그룹이 있으면 스스로 external commit
    /// 으로 들어간다(내 다른 기기가 모두 꺼졌거나 없을 때). 시계는 `clock`.
    pub orphan_wait: Duration,
    /// 이 크기(메시지 JSON 바이트)를 넘는 group Handshake 는 큰 칸부터 blob 으로(§5c — 기본 `MLS_INLINE_MAX_BYTES`). 시험은 작게.
    pub mls_inline_max: usize,
    /// 프로필 사진 PUT 이 일시 실패했을 때 첫 재시도까지(#530 — 5초). 실패가 이어지면 두 배씩 [`Self::avatar_retry_max`]
    /// 까지 늘린다. 그동안 큐는 멈춘다(뒤의 지우기가 PUT 보다 먼저 가지 않게).
    pub avatar_retry_first: Duration,
    /// 그 물러서기의 상한(30초).
    pub avatar_retry_max: Duration,
    /// 프로필 사진 올리기가 이만큼(기본 10초) 답이 없으면 화면에 '네트워크 기다림'을 한 번 — relay 가 멈춰 연결은 열린 채
    /// 답이 없을 때 끊김으로 알기까지 2분 동안 줄 없이 머리글자만 보였다(관문 acct ⑤). 올리기는 그대로 기다린다.
    pub avatar_slow_notice: Duration,
    /// 이 기기의 이름(맥 컴퓨터 이름)을 얻는 함수(#490 28 §4). 연결의 첫 디렉터리에서 부르고, 다듬은 값이 내
    /// `DirectoryDevice.name` 과 다를 때만 `device.name` 으로 보낸다. `None` 이면 보내지 않는다.
    pub device_name: Option<DeviceNameFn>,
    /// 이 기기가 붙는 판(`hello.v`)이자 받아 여는 메시지 `v` 의 상한. 제품은 늘 `PROTOCOL_VERSION` — 시험만 낮춰 옛 판
    /// 기기를 흉내 낸다(#598 ② 판이 섞여 돎).
    pub protocol: u32,
    /// 늘 붙어 있지 않는 기기(휴대폰 — 모바일 검증 S3): relay 가 `lodelai-features` 에 `no_duty` 를 알릴 때만 hello 에
    /// `no_duty: true` 를 실어 duty(기기 넣기·다시 들기 Commit) 후보에서 빠진다. 옛 relay 는 모르는 칸을 거절해 싣지 않는다.
    pub no_duty: bool,
    /// #1249 이 앱이 `own_alert{kind:"trouble"}` 푸시 문구(`own.trouble.push`)를 안다(휴대폰) — relay 가 `own_alert_trouble` 을
    /// 알리고 `own` 을 켤 때만 hello 에 `own_trouble: true` 를 싣는다(relay 는 그 기기에만 그 푸시를 보낸다).
    pub own_trouble_push: bool,
    /// #2137 이 앱이 `own_alert{kind:"undelivered"}` 푸시 문구(「보낸 글이 안 들어갔어요」)를 안다(휴대폰) — relay 가
    /// `own_alert_undelivered` 를 알리고 `own` 을 켤 때만 hello 에 `own_undelivered: true` 를 싣는다.
    pub own_undelivered_push: bool,
    /// #2338 이 앱이 `own_alert{kind:"waiting"}` 푸시 문구(`own.waiting.push`)를 안다(휴대폰) — relay 가 `own_alert_waiting` 을
    /// 알리고 `own` 을 켤 때만 hello 에 `own_waiting: true` 를 싣는다.
    pub own_waiting_push: bool,
    /// #2450 ⑤ 이 앱이 `own_alert{kind:"mac_back_sent"|"mac_back_launch"}` 푸시 문구(`own.mac.back.sent`·`own.mac.back.launch`)를
    /// 안다(휴대폰) — relay 가 `own_alert_mac_back` 을 알리고 `own` 을 켤 때만 hello 에 `own_mac_back: true` 를 싣는다.
    pub own_mac_back_push: bool,
    /// #2593 이 앱 코어가 내 기기끼리 읽음 맞추기 글(kind own_read)을 받아 적용한다 — relay 가 `own_read` 를 알리고 `own` 을
    /// 켤 때만 hello 에 `own_read: true` 를 싣는다(relay 는 그 기기에만 own_read 를 전한다). 기본 꺼짐 — 받는 길을 가진 코어만 켠다.
    pub own_read: bool,
    /// 메일 확인 끊기로 끊긴 내 옛 기기의 폐기 증명을 뒤늦게 서명해 올린다(#1479, relay 기능 `late_revoke_proof` 가 있을 때).
    /// 기본 켬 — 끄는 것은 그 길 없이 못 드는 장면을 보는 시험뿐.
    pub late_proof: bool,
    /// 이 기기의 OS(ws.schema DeviceOs — `macos`·`ios`·`android` 등). relay 가 `device_os` 기능을 알리거나 판이
    /// [`DEVICE_OS_PROTOCOL`] 이상일 때 기기 이름과 함께 `device.name` 에 싣는다(헤더는 터널이 지울 수 있다). `None` 이면 싣지 않는다.
    pub device_os: Option<String>,
    /// 이 클라이언트가 붙을 relay 의 가장 낮은 판(휴대폰 = [`DEVICE_OS_PROTOCOL`]). relay 가 받는 가장 높은 판이 이보다 낮으면
    /// [`Inbound::VersionUnsupported`]`(ServerOutdated, max)` 를 내고 붙지 않는다(데스크톱의 옛 relay 와 같은 길 —
    /// [`Config::version_retry`] 마다 다시 본다). 판을 모르면(헤더·healthz 둘 다 못 읽음) 막지 않는다. `None` 이면 보지 않는다.
    pub min_protocol: Option<u32>,
    /// 시험 손잡이(#846): 참이면 받은 확정 전 group Commit 에 `commit_ack` 를 내지 않는다 — 붙어 있지만 표 없는 투표자로
    /// relay 가 Commit 을 붙잡게 하는 장면용. 제품은 늘 거짓.
    #[doc(hidden)]
    pub hold_commit_ack: bool,
}

/// `device.name` 의 `os`·디렉터리 내 기기 `online` 이 든 relay 판(판 15).
pub const DEVICE_OS_PROTOCOL: u32 = 15;

/// [`Config::device_name`] — 부를 때마다 지금 이름을 돌려준다(못 얻으면 `None`).
pub type DeviceNameFn = std::sync::Arc<dyn Fn() -> Option<String> + Send + Sync>;

impl Config {
    /// 첨부 임시 폴더([`Self::files_dir`], 없으면 임시 폴더 아래) — 연결 루프와 임시 파일 메서드가 같은 곳을 본다.
    #[must_use]
    pub fn blobs_dir(&self) -> std::path::PathBuf {
        self.files_dir
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("lodelai-client-blobs"))
    }

    pub fn new(
        ws_url: impl Into<String>,
        server_name: impl Into<String>,
        user: impl Into<String>,
        keys: DeviceKeys,
        mls_store_key: zeroize::Zeroizing<[u8; 32]>,
    ) -> Self {
        Self {
            ws_url: ws_url.into(),
            server_name: server_name.into(),
            user: user.into(),
            keys,
            // #1033: 끊김을 최악 15초(ping 10초 + 답 5초) 안에 안다. 휴대폰은 뒤로 가면 연결을 닫으므로 붙어 있는 동안은 늘 앞이다.
            ping_interval: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(90),
            pong_timeout: Duration::from_secs(5),
            send_interval: Duration::from_millis(100),
            backoff_max: Duration::from_secs(30),
            version_retry: Duration::from_secs(15 * 60),
            reject_grace: Duration::from_secs(30),
            registered: true,
            suspend_retry: Duration::from_secs(15 * 60),
            suspend_floor: Duration::from_secs(30),
            unknown_device_wait: Duration::from_secs(5),
            files_dir: None,
            group_gap_wait: Duration::from_secs(30),
            send_ack_wait: Duration::from_secs(30),
            group_info_wait: Duration::from_secs(30),
            revoke_flush_wait: Duration::from_secs(3),
            groups: lodelai_protocol::constants::GROUPS_ENABLED,
            mls_store_key,
            key_package_target: mls_conn::KP_TARGET,
            update_every_msgs: 100,
            update_check: Duration::from_secs(600),
            orphan_wait: Duration::from_secs(1800),
            mls_inline_max: usize::try_from(lodelai_protocol::constants::MLS_INLINE_MAX_BYTES)
                .unwrap_or(49_152),
            avatar_retry_first: Duration::from_secs(5),
            avatar_retry_max: Duration::from_secs(30),
            avatar_slow_notice: Duration::from_secs(10),
            device_name: None,
            protocol: lodelai_protocol::PROTOCOL_VERSION,
            no_duty: false,
            own_trouble_push: false,
            own_undelivered_push: false,
            own_waiting_push: false,
            own_mac_back_push: false,
            own_read: false,
            late_proof: true,
            device_os: None,
            min_protocol: None,
            hold_commit_ack: false,
        }
    }
}

/// 그룹 메시지인가(묶음 16 — kind group, 그룹 주소, 헤더 group).
#[must_use]
pub fn is_group_message(message: &Value) -> bool {
    message.get("kind").and_then(Value::as_str) == Some("group")
        || group_io::group_context(message).is_some()
}

/// 수신 채널 용량. core 가 느리면 WS 읽기가 멈춘다(메모리가 커지지 않게).
pub const INBOUND_CAPACITY: usize = 256;

/// [`RelayClient::reconnect_now`] 를 받는 가장 짧은 간격.
pub const RECONNECT_NOW_MIN: std::time::Duration = std::time::Duration::from_secs(3);

/// 조직 관리자 동작(#355, [`RelayClient::org_admin`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrgAdmin {
    RenameOrg(String),
    /// 조직 고유색: `Some("#rrggbb")` 정함, `None` 지움.
    SetOrgColor(Option<String>),
    /// #845 둘째 ② 조직 밖 연락 막기: 참 = 켬(`closed`), 거짓 = 끔.
    SetOrgExternal(bool),
    CreateTeam(String),
    RenameTeam {
        id: String,
        name: String,
    },
    DeleteTeam(String),
}

/// #845 연락처 동작([`RelayClient::link`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkAct {
    /// 연락 요청 — 이메일 또는 아이디(정확히 하나는 부르는 쪽이 본다).
    Request {
        email: Option<String>,
        user: Option<String>,
    },
    Answer {
        id: String,
        answer: String,
    },
    Remove {
        peer: String,
        block: bool,
    },
    /// 내가 막은 사람을 푼다(`link.unblock`, 기능 표시 `link_unblock` 일 때만 — 부르는 쪽이 가른다). 답은 req 로 맞춘다 —
    /// 막은 적 없는 사람·모르는 사람도 성공([`LinkDone::Sent`], 끝 상태가 '막지 않음'). 다시 연락처가 되지는 않는다.
    Unblock {
        peer: String,
    },
    /// #923 사람을 막는다(`link.block`, 기능 표시 `link_block` 일 때만 — 부르는 쪽이 가른다). 연락처를 끊지는 않는다
    /// (그것은 [`LinkAct::Remove`]). 답은 req 로 맞춘다 — 모르는 사람·나 자신·이미 막음도 같은 성공([`LinkDone::Sent`]),
    /// relay 내부 오류는 [`LinkDone::Internal`]. 줄이 생겼는지는 뒤따르는 디렉터리 `blocked` 로만 안다.
    Block {
        peer: String,
    },
    /// #923 신고(`report`, 기능 표시 `report` 일 때만). `frame` 은 `t`·`req` 를 뺀 나머지 칸(`peer`·`reason`·`group?`·
    /// `note?`·`messages`) — 본문이 들었으니 로그에 남기지 않는다. 답 [`LinkDone::Sent`](대상이 없어도 같은 답),
    /// 상한 [`LinkDone::Limited`], 메일 실패 [`LinkDone::Internal`].
    Report {
        frame: serde_json::Value,
    },
    Update {
        peer: String,
        task_ok: bool,
    },
    Withdraw {
        id: String,
    },
    /// #845 §7-26 보낸 조직 초대 거두기(관리자 누구나) — 답 프레임 없음.
    OrgInviteWithdraw {
        id: String,
    },
    /// #845 §7-26 내가 보낸 그룹 초대 거두기 — 답 프레임 없음.
    GroupInviteWithdraw {
        id: String,
    },
    /// #845 ④ 내 초대 링크 토큰(없으면 relay 가 만듦, `rotate` 면 새로) — 답 [`LinkDone::Token`].
    ContactLink {
        rotate: bool,
    },
    /// #845 §7-23 남의 초대 링크 주인 미리보기 — 답 [`LinkDone::Preview`].
    Preview {
        token: String,
    },
    /// 남의 초대 링크로 연락 맺기 — 답은 늘 보냄(모르는·끝난 토큰도 같음, 결과는 디렉터리).
    Join {
        token: String,
    },
    /// #845 ④ 조직 관리자가 이메일로 초대 — 답은 늘 보냄(`org.invite.sent`).
    OrgInvite {
        email: String,
    },
    /// #845 ④ 그룹 멤버가 사람을 초대(이메일 또는 아이디) — 답은 늘 보냄(`group.invite.sent`).
    GroupInvite {
        group: String,
        email: Option<String>,
        user: Option<String>,
    },
    /// 받은 조직 초대에 답(`accept`·`decline`). 답 프레임 없음.
    OrgAnswer {
        id: String,
        answer: String,
    },
    /// 받은 그룹 초대에 답(`accept`·`decline`). 답 프레임 없음.
    GroupAnswer {
        id: String,
        answer: String,
    },
    /// #845 §7-46 조직 초대 코드의 카드(읽기만) — 답 [`LinkDone::Frame`](`org_name`… 또는 `other_email` 또는 `gone`).
    OrgCodeCheck {
        code: String,
    },
    /// #845 §7-46 개인 공간 → 초대 코드의 조직으로 — 답 [`LinkDone::Frame`](`refused?`·`email?`). 성공이면 뒤에 org_changed·닫힘.
    OrgJoin {
        code: String,
        teams: Vec<String>,
    },
    /// #845 §7-46 개인 공간 → 새 조직을 만들고 그리로 — 답 [`LinkDone::Frame`](`refused?`·`email?`).
    OrgCreate {
        name: String,
        setup_code: Option<String>,
    },
    /// #845 둘째 ③ 조직 밖 연락 막기를 켜면 영향받는 수(조직 전체, 읽기만 — [`Inbound::Ready`] 의 `org_external_preview` 가 참일
    /// 때만). 답 [`LinkDone::Frame`](`frozen`·`pending`·`invites`), 조직당 시간당 상한이면 [`LinkDone::Limited`].
    OrgExternalPreview,
    /// #845 둘째 ① 친구 목록 통째 덮어쓰기(`list.put`, `lists` 가 참일 때만). 답 프레임 없음 — 결과는 디렉터리 `lists`.
    ListPut {
        list_id: String,
        name: String,
        users: Vec<String>,
    },
    /// #845 둘째 ① 친구 목록 지우기(`list.delete`). 답 프레임 없음(없는 id 는 조용히 성공).
    ListDelete {
        list_id: String,
    },
    /// #845 §7-56 대화 음소거(`mute.set`, [`Inbound::Ready`] 의 `mutes` 가 참일 때만). `until`: `None` = 풀 때까지,
    /// `Some(Some(RFC3339))` = 그때까지, `Some(None)` = 풂. 답 프레임 없음(결과는 디렉터리 `mutes`).
    Mute {
        conv: String,
        until: Option<Option<String>>,
    },
    /// #880 대화 고정 한 동작(`pin.set`, [`Inbound::Ready`] 의 `pins` 가 참일 때만). `index`: 0~8 = 그 자리에(있으면 옮기기),
    /// `None` = 풂. 답 프레임 없음 — 성공은 디렉터리 `pins`, 거절은 [`Inbound::PinRefused`](보내고 바로 끝, 기다리지 않음).
    Pin {
        conv: String,
        index: Option<u8>,
    },
    /// #1161 디렉터리 `removed_from`(관리자가 조직에서 내보낸 안내)을 사람이 봤다(`removed_from.seen`, 판 17 relay 만 — 그 칸을
    /// 받은 연결에서만 보낸다). 답 프레임 없음 — relay 가 줄을 지우고 `removed_from` 없는 디렉터리를 다시 보낸다.
    RemovedFromSeen,
}

/// [`RelayClient::link`] 의 결과.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkDone {
    /// 보냈다(요청이면 relay 가 받았다 — 이메일은 계정 있음·없음이 같다).
    Sent,
    /// 아이디 요청인데 그런 아이디가 없다.
    UnknownUser,
    /// 연락 요청 한도 — 다시 되는 때(RFC 3339 relay 값 그대로, 모르면 `None`).
    Limited { until: Option<String> },
    /// #923 relay 내부 오류(`error{internal, ref}`) — [`LinkAct::Block`]·[`LinkAct::Report`] 에만(그 밖은 예전처럼 거절).
    Internal,
    /// 내 초대 링크 토큰([`LinkAct::ContactLink`]). 로그·감사에 남기지 않는다.
    Token(String),
    /// 초대 링크 미리보기([`LinkAct::Preview`]) — relay 답 프레임 그대로(`name?`·`look?`·`mine?`·`gone?`, `t`·`req` 뺌).
    Preview(serde_json::Value),
    /// #845 §7-46 조직 옮기기 답([`LinkAct::OrgCodeCheck`]·[`LinkAct::OrgJoin`]·[`LinkAct::OrgCreate`]) — `t`·`req` 뺀 프레임.
    Frame(serde_json::Value),
}

/// 이 기기의 신원: 사람 주소(`user@server`)와 기기 지문. core 가 보낼 메시지의 `from` 을 찍을 때 쓴다(protocol §1 ④).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Me {
    /// `user@server` — 사람 주소.
    pub address: String,
    pub device_id: String,
}

/// 클라이언트 핸들. 연결 루프는 tokio 태스크로 돈다.
pub struct RelayClient {
    store: Arc<Store>,
    /// [`Self::send_waits`].
    send_waits: Arc<std::sync::Mutex<Vec<SendWait>>>,
    /// 연결 루프와 같이 쓰는 「내 external commit 이 확정을 기다리는 그룹」— 시험이 그 틈을 만들 때만 여기서 건드린다.
    rejoin_pending: conn::RejoinPending,
    /// 연결 루프와 같이 쓰는 그룹 epoch 물음 표(#2266) — 시험만 본다.
    pending_asks: Arc<std::sync::Mutex<std::collections::HashMap<String, conn::PendingAsk>>>,
    /// 시험용 [`Self::test_drop_group_info`].
    drop_group_info: Arc<std::sync::atomic::AtomicBool>,
    /// 시험용 [`Self::test_hold_big_handshake`].
    hold_mls_up: Arc<std::sync::atomic::AtomicBool>,
    /// [`Self::send_waits_changed`].
    send_waits_changed: Arc<Notify>,
    /// MLS 상태(묶음 22) — 그룹 화면 상태를 여기서. 메모리 큐 시험만 없음.
    mls_state: Option<Arc<conn::Mls>>,
    keys: DeviceKeys,
    me: Me,
    clock: Arc<dyn Clock>,
    wake: Arc<Notify>,
    /// #1033 [`Self::probe`].
    probe: Arc<Notify>,
    /// [`Self::reconnect_now`].
    kick: Arc<Notify>,
    /// 마지막으로 받아들인 [`Self::reconnect_now`] — [`RECONNECT_NOW_MIN`] 안의 것은 버린다.
    kicked: std::sync::Mutex<Option<std::time::Instant>>,
    directory: Arc<RwLock<Value>>,
    /// '다시 받기'(묶음 22 §9 `CmdConversationRejoin`) 로 다시 들어갈 그룹(헤더 값) — 연결 루프가 꺼내 간다.
    rejoin_asks: Arc<std::sync::Mutex<Vec<String>>>,
    /// [`Self::hold_group_deliveries`].
    holding: Arc<std::sync::atomic::AtomicBool>,
    unheld: Arc<std::sync::atomic::AtomicBool>,
    shutdown: watch::Sender<bool>,
    revoke: mpsc::UnboundedSender<(bool, oneshot::Sender<Result<()>>)>,
    control: mpsc::UnboundedSender<(conn::Control, oneshot::Sender<conn::ControlAnswer>)>,
    typing: mpsc::UnboundedSender<Value>,
    own_stream: mpsc::UnboundedSender<conn::OwnOut>,
    /// 흘림 줄(#1042, [`own_pace`]) — 연결 루프와 같이 쥔다.
    own_pace: Arc<std::sync::Mutex<own_pace::Pacer>>,
    register: mpsc::UnboundedSender<RegisterRequest>,
    avatar_get: mpsc::UnboundedSender<files::AvatarFetch>,
    history_ops: mpsc::UnboundedSender<files::HistoryOp>,
    /// [`Config::blobs_dir`].
    blobs_dir: std::path::PathBuf,
    /// [`Config::groups`].
    groups: bool,
    task: Option<tokio::task::JoinHandle<()>>,
    /// 연결 루프가 끝나면 true(끝나며 보낸 쪽이 사라져도 끝난 것).
    ended: watch::Receiver<bool>,
    /// #870 맥 잠듦 — [`Self::sleep`]·[`Self::wake`]·[`Self::quit`].
    away: Arc<conn::Away>,
    /// #1249 보낼 「에이전트 문제」 알림 하나([`conn::Shared::trouble`]).
    trouble: Arc<std::sync::atomic::AtomicBool>,
    /// #2137 보낼 「내 글이 안 들어감」 알림 하나([`conn::Shared::undelivered`]).
    undelivered: Arc<std::sync::atomic::AtomicBool>,
    /// #2338 보낼 「맥 작업 화면에서 기다림」 알림 하나([`conn::Shared::waiting`]).
    waiting: Arc<std::sync::atomic::AtomicBool>,
    /// #2450 ⑤ 보낼 「맥 켜짐 · 밀린 글이 감」 알림 하나([`conn::Shared::mac_back_sent`]).
    mac_back_sent: Arc<std::sync::atomic::AtomicBool>,
    /// #2450 ⑤ 보낼 「맥 켜짐 · 에이전트를 열 수 있음」 알림 하나([`conn::Shared::mac_back_launch`]).
    mac_back_launch: Arc<std::sync::atomic::AtomicBool>,
    /// #2450 ⑤ 지금 relay 가 맥 켜짐 알림을 아나([`conn::Shared::mac_back_known`]).
    mac_back_known: Arc<std::sync::atomic::AtomicBool>,
    /// #2439 지금 relay 가 own_control 첨부를 받나([`conn::Shared::own_files_known`]).
    own_files_known: Arc<std::sync::atomic::AtomicBool>,
    /// #2593 지금 연결이 hello.own_read 를 실었나([`conn::Shared::own_read_known`]).
    own_read_known: Arc<std::sync::atomic::AtomicBool>,
}

/// MLS 저장을 연다. 열쇠가 바뀌었으면(Keychain 의 저장 열쇠를 잃음 — 앱의 지움이 Keychain 만 지우고 끊긴 이 판 전 저장소 등)
/// 저장된 값은 열 수 없다 — 비우고 새 열쇠로 연다(그룹은 다시 들어간다, [`mls_store::MlsStore::reset`] 의 쓰임). 예전엔 여기서
/// 시작이 실패해 붙지 못했다(#2330).
fn open_mls(
    path: &Path,
    key: &zeroize::Zeroizing<[u8; 32]>,
    rng: Arc<dyn Rng>,
) -> Result<mls_store::MlsStore> {
    match mls_store::MlsStore::open(path, key, rng.clone()) {
        Err(mls_store::MlsStoreError::KeyMismatch) => {
            mls_store::MlsStore::reset(path, key)?;
            tracing::warn!("MLS 저장 열쇠가 바뀜 — 저장을 비우고 새 열쇠로 시작(#2330)");
            Ok(mls_store::MlsStore::open(path, key, rng)?)
        }
        r => Ok(r?),
    }
}

impl RelayClient {
    /// 큐(SQLite)를 열고 연결 루프를 띄운다. 큐에 남아 있던 것은 접속 뒤 이어서 보낸다. `rng` 는 봉투 난수(제품 = OS 난수,
    /// 시험 = 시드 난수, #313 결정 a).
    ///
    /// # Errors
    /// 큐를 못 열면.
    pub fn start(
        mut config: Config,
        db_path: &Path,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
    ) -> Result<(Self, mpsc::Receiver<Inbound>)> {
        let store = Arc::new(Store::open(db_path)?);
        // #2330 다른 기기 키의 저장소(옛 키를 지운 뒤 같은 파일로 다시 가입) — 그 신원의 MLS 그룹·받아들인 내 기기 모습은 이 기기
        // 것이 아니다. 비우고 새 기기처럼 시작한다(쥔 글은 그대로). MLS 를 먼저 비우고 주인을 나중에 적는다 — 사이에서 끊겨도
        // 다음 기동이 다시 판정한다.
        let me = config.keys.device_id().as_str().to_owned();
        let stale = store.owner()?.filter(|o| *o != me);
        if stale.is_some() {
            mls_store::MlsStore::reset(db_path, &config.mls_store_key)?;
        }
        store.claim(&me, &config.user)?;
        if let Some(old) = stale {
            tracing::warn!(
                old = %old,
                "저장소가 다른 기기 키의 것 — MLS 저장·내 기기 모습을 비우고 새 기기처럼 시작(#2330)"
            );
        }
        if config.files_dir.is_none() {
            config.files_dir = db_path.parent().map(|p| p.join("blobs"));
        }
        // MLS 저장은 같은 DB 파일에 자기 연결(outbox 쓰기와 트랜잭션이 섞이지 않게 — mls_store).
        let mls = Some(Arc::new(conn::Mls {
            provider: mls::Provider::new(open_mls(db_path, &config.mls_store_key, rng.clone())?),
            signer: mls::DeviceSigner::new(config.keys.signing.clone()),
        }));
        Ok(Self::start_with(config, store, mls, clock, rng))
    }

    pub fn start_with_store(
        config: Config,
        store: Arc<Store>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
    ) -> (Self, mpsc::Receiver<Inbound>) {
        Self::start_with(config, store, None, clock, rng)
    }

    fn start_with(
        config: Config,
        store: Arc<Store>,
        mls: Option<Arc<conn::Mls>>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
    ) -> (Self, mpsc::Receiver<Inbound>) {
        let (tx, rx) = mpsc::channel(INBOUND_CAPACITY);
        let wake = Arc::new(Notify::new());
        let probe = Arc::new(Notify::new());
        let kick = Arc::new(Notify::new());
        let directory = Arc::new(RwLock::new(Value::Null));
        let rejoin_asks: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let holding: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let send_waits: Arc<std::sync::Mutex<Vec<SendWait>>> = Arc::default();
        let rejoin_pending = conn::RejoinPending::default();
        let drop_group_info: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let hold_mls_up: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let send_waits_changed = Arc::new(Notify::new());
        let unheld: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let away = Arc::new(conn::Away::new());
        let trouble = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let undelivered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiting = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mac_back_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mac_back_launch = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mac_back_known = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let own_files_known = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let own_read_known = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (revoke, revoke_rx) = mpsc::unbounded_channel();
        let (control, control_rx) = mpsc::unbounded_channel();
        let (register, register_rx) = mpsc::unbounded_channel();
        let (avatar_get, avatar_get_rx) = mpsc::unbounded_channel();
        let (history_ops, history_ops_rx) = mpsc::unbounded_channel();
        let blobs_dir = config.blobs_dir();
        let (typing, typing_rx) = mpsc::unbounded_channel();
        let (own_stream, own_stream_rx) = mpsc::unbounded_channel();
        let own_pace: Arc<std::sync::Mutex<own_pace::Pacer>> = Arc::default();
        let keys = config.keys.clone();
        let groups = config.groups;
        let me = Me {
            address: format!("{}@{}", config.user, config.server_name),
            device_id: keys.device_id().as_str().to_owned(),
        };
        let mls_state = mls.clone();
        let pending_asks: Arc<
            std::sync::Mutex<std::collections::HashMap<String, conn::PendingAsk>>,
        > = Arc::default();
        let run = conn::run(conn::Shared {
            config,
            clock: clock.clone(),
            store: store.clone(),
            mls,
            me_address: me.address.clone(),
            out_frames: std::sync::Mutex::default(),
            create_retried: std::sync::Mutex::default(),
            commit_tries: std::sync::Mutex::default(),
            latest_change: std::sync::Mutex::default(),
            row_wait: std::sync::Mutex::default(),
            epoch_moved: std::sync::atomic::AtomicBool::default(),
            send_waits: send_waits.clone(),
            send_waits_changed: send_waits_changed.clone(),
            duty_wait: std::sync::Mutex::default(),
            row_kps: std::sync::Mutex::default(),
            update_checked: std::sync::Mutex::default(),
            rejoining: rejoin_pending.0.clone(),
            rejoin_sent: rejoin_pending.1.clone(),
            rejoin_redo: rejoin_pending.2.clone(),
            pair_joined: std::sync::Mutex::default(),
            self_wait: std::sync::Mutex::default(),
            self_wait_dir: std::sync::atomic::AtomicBool::default(),
            kp_waits: std::sync::Mutex::default(),
            unacked_rows: std::sync::Mutex::default(),
            kp_release: std::sync::atomic::AtomicBool::default(),
            duty_guard: std::sync::Mutex::default(),
            duty_wake: std::sync::Mutex::default(),
            own_devices_seen: std::sync::Mutex::default(),
            held_pending: std::sync::atomic::AtomicBool::default(),
            groups: std::sync::Mutex::default(),
            failed_commits: std::sync::Mutex::default(),
            unreadable_acks: std::sync::Mutex::default(),
            agent_unavailable_ok: std::sync::atomic::AtomicBool::default(),
            abort_undeliverable_ok: std::sync::atomic::AtomicBool::default(),
            unreadable_queue: std::sync::Mutex::default(),
            rejoin_once: std::sync::Mutex::default(),
            rejoin_now: std::sync::Mutex::default(),
            rejoin_unknown: std::sync::Mutex::default(),
            external_joiners: std::sync::Mutex::default(),
            self_updates: std::sync::Mutex::default(),
            dir_pulls: std::sync::Mutex::default(),
            known_groups: std::sync::Mutex::default(),
            joining_sent: std::sync::Mutex::default(),
            joining_reported: std::sync::Mutex::default(),
            rejoined: std::sync::Mutex::default(),
            orphan_tried: std::sync::Mutex::default(),
            self_start_tried: std::sync::Mutex::default(),
            rejoin_fails: std::sync::Mutex::default(),
            rejoin_answers: std::sync::Mutex::default(),
            pending_asks: pending_asks.clone(),
            pair_probe: std::sync::Mutex::default(),
            drop_group_info: drop_group_info.clone(),
            hold_mls_up: hold_mls_up.clone(),
            late_proof: std::sync::atomic::AtomicBool::new(false),
            late_proof_sent: std::sync::Mutex::default(),
            rejoin_waiting: std::sync::Mutex::default(),
            blob_jobs: std::sync::Mutex::default(),
            rejoin_asks: rejoin_asks.clone(),
            holding: holding.clone(),
            unheld: unheld.clone(),
            wake: wake.clone(),
            probe: probe.clone(),
            kick: kick.clone(),
            directory: directory.clone(),
            inbound: tx,
            shutdown: shutdown_rx,
            revoke: revoke_rx,
            revoke_req: None,
            control: control_rx,
            register: register_rx,
            avatar_get: avatar_get_rx,
            history_ops: history_ops_rx,
            typing: typing_rx,
            own_stream: own_stream_rx,
            own_pace: own_pace.clone(),
            rng: rng.clone(),
            away: away.clone(),
            trouble: trouble.clone(),
            undelivered: undelivered.clone(),
            waiting: waiting.clone(),
            mac_back_sent: mac_back_sent.clone(),
            mac_back_launch: mac_back_launch.clone(),
            mac_back_known: mac_back_known.clone(),
            own_files_known: own_files_known.clone(),
            own_read_known: own_read_known.clone(),
        });
        // 연결 루프가 끝났음 — [`Self::close`] 가 쥔 수와 상관없이 닫힘을 기다린다.
        let (ended_tx, ended) = watch::channel(false);
        // 줄마다 어느 기기의 연결인지(#2508 — 한 프로세스에 기기 여럿인 시험에서 Welcome·다시 들기 줄이 누구 것인지 갈림).
        let span = tracing::info_span!("relay", device = %me.device_id);
        let task = tokio::spawn(tracing::Instrument::instrument(
            async move {
                run.await;
                let _ = ended_tx.send(true);
            },
            span,
        ));
        (
            Self {
                store,
                send_waits,
                rejoin_pending,
                pending_asks,
                drop_group_info,
                hold_mls_up,
                send_waits_changed,
                mls_state,
                keys,
                me,
                clock,
                wake,
                probe,
                kick,
                kicked: std::sync::Mutex::default(),
                directory,
                rejoin_asks,
                holding,
                unheld,
                shutdown,
                revoke,
                control,
                typing,
                own_stream,
                own_pace,
                register,
                avatar_get,
                history_ops,
                blobs_dir,
                groups,
                task: Some(task),
                ended,
                away,
                trouble,
                undelivered,
                waiting,
                mac_back_sent,
                mac_back_launch,
                mac_back_known,
                own_files_known,
                own_read_known,
            },
            rx,
        )
    }

    /// 영속 큐에 넣는다(동기). 성공하면 연결 루프가 접속 중일 때 보낸다.
    ///
    /// # Errors
    /// 메시지 형식이 틀렸거나 서명·저장에 실패하면.
    pub fn enqueue(&self, out: &Outgoing) -> Result<()> {
        if !self.groups {
            let grouped = match out {
                Outgoing::Send { message } | Outgoing::SendFiles { message, .. } => {
                    is_group_message(message)
                }
                Outgoing::GroupChange { .. } => true,
                _ => false,
            };
            if grouped {
                return Err(Error::GroupsOff);
            }
        }
        outbox::enqueue(&self.store, &self.keys, self.clock.as_ref(), out)?;
        self.wake.notify_one();
        // #1033: 사람이 보낸 글이면 지금 붙어 있는지 바로 본다 — 끊겼으면 `pong_timeout` 안에 '다시 연결 중'.
        if matches!(out, Outgoing::Send { .. } | Outgoing::SendFiles { .. }) {
            self.probe.notify_one();
        }
        Ok(())
    }

    /// #1033 즉시 탐침: 연결이 살아 있는지 ping 하나로 바로 본다 — `pong_timeout`(5초) 안에 아무 답이 없으면 끊고 다시 붙는다
    /// (`Inbound::Disconnected`). 앱이 네트워크 바뀜(와이파이↔데이터·다시 잡힘)·앞으로 옴 때 부른다. 붙어 있지 않으면 다음
    /// 연결에서 한 번(무해).
    pub fn probe(&self) {
        self.probe.notify_one();
    }

    /// 사람이 「당겨서 새로고침」 — 다시 붙기를 기다리는 중(물러섬·15분 간격의 판 불일치·인증 거절·멈춘 계정)이면 남은 기다림을
    /// 건너뛰고 지금 한 번 붙어 본다. relay 가 늦추라 한 기다림(`rate_limited`)과 잠듦은 그대로 둔다. 붙어 있으면
    /// [`Self::probe`] 와 같다(살아 있는지 ping 하나). 접속 중이면 아무 일 없음.
    /// 연달아 당겨도 [`RECONNECT_NOW_MIN`] 에 한 번만 받는다(당긴 수만큼 handshake 가 나가지 않게).
    pub fn reconnect_now(&self) {
        {
            let mut last = self
                .kicked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last.is_some_and(|t| t.elapsed() < RECONNECT_NOW_MIN) {
                return;
            }
            *last = Some(std::time::Instant::now());
        }
        self.kick.notify_waiters();
        self.probe.notify_one();
    }

    /// 마지막으로 받은 디렉터리(동기). 아직 없으면 `Null`.
    /// 큐에 있지만 대상 쪽 사정으로 기다리는 보낸 메시지와 그 까닭(hosted 11-04 C — 보낸 쪽 '기다리는 중' 표시용).
    /// 연결 루프가 차례를 고를 때마다 새로 쓴다. 연결이 없을 때는 비어 있다(그때는 연결 상태가 까닭이다).
    pub fn send_waits(&self) -> Vec<SendWait> {
        self.send_waits
            .lock()
            .map(|w| w.clone())
            .unwrap_or_default()
    }

    /// 시험용(#1733): 그 그룹에 낸 내 external commit 이 아직 확정을 기다리는 것처럼 표시하거나(`true`) 걷는다. relay 의 확정
    /// 창을 시험에서 열어 둘 길이 없어(붙어 있으면서 답하지 않는 투표자가 필요하다) 그 틈의 클라이언트 상태만 만든다.
    #[doc(hidden)]
    pub fn test_rejoin_pending(&self, gid: &str, on: bool) {
        if let (Ok(mut r), Ok(mut t)) = (self.rejoin_pending.0.lock(), self.rejoin_pending.1.lock())
        {
            if on {
                r.insert(gid.to_owned(), (u64::MAX, [0; 32]));
                t.insert(gid.to_owned(), (tokio::time::Instant::now(), false));
            } else {
                r.remove(gid);
                t.remove(gid);
            }
        }
        self.kick.notify_waiters();
    }

    /// 시험용(#2225): 켜면 `group_info` 답을 받지 않은 것처럼 버린다 — relay 가 다시 들기 물음에 답하지 않는 틈을 만든다.
    #[doc(hidden)]
    pub fn test_drop_group_info(&self, on: bool) {
        self.drop_group_info
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// 시험용(#2225): 켠 동안 큰 Handshake(§5c) 올리기를 쥔다 — 올리는 중인 틈을 만든다. 끄면 올린다.
    #[doc(hidden)]
    pub fn test_hold_big_handshake(&self, on: bool) {
        self.hold_mls_up
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// 시험용(#2222): `me`·`peer` 의 1:1 로컬 그룹 epoch(없으면 `None`) — 갈아 끼웠는지·그대로인지 본다.
    #[doc(hidden)]
    #[must_use]
    pub fn test_pair_epoch(&self, me: &str, peer: &str) -> Option<u64> {
        let m = self.mls_state.as_deref()?;
        mls_conn::load(m, &mls_conn::conv(me, peer).gid).map(|g| g.epoch().as_u64())
    }

    /// 시험용(#2225): 그 그룹에 내 Commit(잎 Update)을 만들어 두고 보내지 않는다 — 결과가 오지 않을 pending 이 남은 상태
    /// (실제 사고의 꼴). 남았으면 `true`.
    #[doc(hidden)]
    #[must_use]
    pub fn test_orphan_commit(&self, gid: &str) -> bool {
        let Some(m) = self.mls_state.as_deref() else {
            return false;
        };
        let Some(mut g) = mls_conn::load(m, gid.as_bytes()) else {
            return false;
        };
        let _ = mls_conn::group_commit(
            m,
            &self.keys,
            &mut g,
            &serde_json::json!({}),
            &mls_conn::Change::Update,
        );
        mls_conn::load(m, gid.as_bytes()).is_some_and(|g| g.pending_commit().is_some())
    }

    /// 시험용(#2230): 그 그룹에서 `device` 의 잎을 빼는 내 Commit(op remove, 대상 `subject`, 변경 줄 키 `change_id`)을 만들어
    /// 두고 보내지 않는다 — 사람 op 의 임자 없는 pending. 남았으면 `true`.
    #[doc(hidden)]
    #[must_use]
    pub fn test_orphan_remove(
        &self,
        gid: &str,
        device: &str,
        subject: &str,
        change_id: &str,
    ) -> bool {
        let Some(m) = self.mls_state.as_deref() else {
            return false;
        };
        let Some(mut g) = mls_conn::load(m, gid.as_bytes()) else {
            return false;
        };
        let epoch = g.epoch().as_u64();
        let leaves: Vec<_> = mls_conn::leaf_devices(&g)
            .into_iter()
            .filter(|(_, d)| d == device)
            .map(|(i, _)| openmls::prelude::LeafNodeIndex::new(i))
            .collect();
        let Some(frame) = mls_conn::group_commit(
            m,
            &self.keys,
            &mut g,
            &serde_json::json!({}),
            &mls_conn::Change::Remove(leaves),
        ) else {
            return false;
        };
        let Some(hash) = mls_conn::frame_commit_hash(&frame) else {
            return false;
        };
        let _ = mls_conn::put_commit_meta(
            m,
            gid.as_bytes(),
            epoch,
            &hash,
            "remove",
            &self.me.address,
            Some(subject),
        );
        let _ = openmls_traits::OpenMlsProvider::storage(&m.provider).put_change(
            gid.as_bytes(),
            epoch,
            change_id,
        );
        mls_conn::load(m, gid.as_bytes()).is_some_and(|g| g.pending_commit().is_some())
    }

    /// 시험용(#2266): 그 그룹(헤더 값)의 epoch 를 relay 에 물었나.
    #[doc(hidden)]
    #[must_use]
    pub fn test_epoch_asked(&self, gid: &str) -> bool {
        self.pending_asks.lock().is_ok_and(|a| a.contains_key(gid))
    }

    /// 시험용(#2266): `me`·`peer` 1:1 그룹의 헤더 값(relay `group_id`).
    #[doc(hidden)]
    #[must_use]
    pub fn test_pair_gid(&self, me: &str, peer: &str) -> String {
        mls_conn::header_of(&mls_conn::conv(me, peer).gid)
    }

    /// 시험용(#2230): 그 그룹의 내 pending 을 `ago_ms` 전에 가진 것처럼 적는다(지금 epoch). pending 이 없으면 `false`.
    #[doc(hidden)]
    #[must_use]
    pub fn test_pending_since_ago(&self, gid: &str, ago_ms: i64) -> bool {
        let Some(m) = self.mls_state.as_deref() else {
            return false;
        };
        let Some(g) = mls_conn::load(m, gid.as_bytes()).filter(|g| g.pending_commit().is_some())
        else {
            return false;
        };
        let at = self.clock.now().0.saturating_sub(ago_ms);
        openmls_traits::OpenMlsProvider::storage(&m.provider)
            .put_pending_at(gid.as_bytes(), g.epoch().as_u64(), at)
            .is_ok()
    }

    /// 시험용(#2230): 그 그룹의 내 pending 을 가진 때로 적힌 값(epoch, ms).
    #[doc(hidden)]
    #[must_use]
    pub fn test_pending_at(&self, gid: &str) -> Option<(u64, i64)> {
        let m = self.mls_state.as_deref()?;
        openmls_traits::OpenMlsProvider::storage(&m.provider)
            .pending_at(gid.as_bytes())
            .ok()
            .flatten()
    }

    /// 시험용(#2230): 그 그룹에 내 pending 이 있나.
    #[doc(hidden)]
    #[must_use]
    pub fn test_has_pending(&self, gid: &str) -> bool {
        self.mls_state
            .as_deref()
            .and_then(|m| mls_conn::load(m, gid.as_bytes()))
            .is_some_and(|g| g.pending_commit().is_some())
    }

    /// 시험용(#1745): 그 그룹의 external commit 을 `ago` 전에 낸 것처럼 낸 때를 돌린다(받아 둔 신호는 그대로). 확정 창을
    /// 실제로 기다리지 않으려고. 표시가 없거나 그만큼 돌릴 수 없으면 `false`.
    #[doc(hidden)]
    pub fn test_rejoin_sent_ago(&self, gid: &str, ago: Duration) -> bool {
        let done = self.rejoin_pending.1.lock().is_ok_and(|mut t| {
            match (t.get_mut(gid), tokio::time::Instant::now().checked_sub(ago)) {
                (Some(e), Some(at)) => {
                    e.0 = at;
                    true
                }
                _ => false,
            }
        });
        self.kick.notify_waiters();
        done
    }

    /// 시험용(#1745): 그 그룹에 결과를 기다리는 내 external commit 표시가 남아 있나.
    #[doc(hidden)]
    pub fn test_rejoin_is_pending(&self, gid: &str) -> bool {
        self.rejoin_pending
            .0
            .lock()
            .is_ok_and(|r| r.contains_key(gid))
    }

    /// [`Self::send_waits`] 가 바뀌면 깨운다(`notified().await` 뒤 다시 읽는다). 연결이 끝나 비울 때도 깨운다.
    pub fn send_waits_changed(&self) -> Arc<Notify> {
        self.send_waits_changed.clone()
    }

    pub fn directory(&self) -> Value {
        self.directory
            .read()
            .map(|d| d.clone())
            .unwrap_or(Value::Null)
    }

    /// 큐에 남아 아직 relay 에 나가지 못한 보낸 메시지 수(로그아웃 미리보기, #325).
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn unsent_count(&self) -> Result<u64> {
        Ok(u64::try_from(self.store.unsent_sends()?).unwrap_or(u64::MAX))
    }

    /// 확인 안 한 기기에서 온(held) 메시지의 첨부 받기를 시작한다 — 코어가 그 기기를 믿었을 때(`release_held`, 묶음 15 §4a).
    /// 그 메시지의 '믿음 기다림' 첨부 수를 돌려준다. relay 보관 7일이 지났으면 받기는 `Failed(Unavailable)` 로 끝난다.
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn release_downloads(&self, msg_id: &str) -> Result<usize> {
        let n = self.store.release_downloads(msg_id)?;
        if n > 0 {
            self.wake.notify_one();
        }
        Ok(n)
    }

    /// 그 메시지의 받을 첨부를 대기열에서 지운다(기기 거부·폐기, 메시지 만료·거두기 — 코어가 행을 `failed` 로 둔다). 이미
    /// 받는 중인 것은 이번 연결이 끝날 때까지 이어질 수 있다. 지운 수.
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn drop_downloads(&self, msg_id: &str) -> Result<usize> {
        // 받다 만 임시 파일도 같이(#1012 §3 ④). 받는 중인 것은 그 작업이 끝내며 정리한다.
        let ids = self.store.download_blob_ids(Some(msg_id))?;
        let n = self.store.drop_downloads(msg_id)?;
        files::parts_drop(&self.blobs_dir, &ids);
        Ok(n)
    }

    /// #1012 그 조각(blob)의 임시 파일에 받아 둔 암호문 바이트 — 이어받기가 나아가고 있나 코어가 본다. 없으면 0.
    #[must_use]
    pub fn history_part_have(&self, blob_id: &str) -> u64 {
        files::part_have(&self.blobs_dir, blob_id)
    }

    /// #1012 그 조각들의 임시 파일을 지운다(옮기기가 끝났다·실패했다·만료됐다).
    pub fn history_parts_drop(&self, blob_ids: &[String]) {
        files::parts_drop(&self.blobs_dir, blob_ids);
    }

    /// #1012 시작 때 쓸기: 받을 첨부에도 `keep_history`(진행 중 옮기기의 조각 blob_id)에도 없는 받기 임시 파일, 그리고
    /// 마지막으로 쓴 지 48시간 넘은 것을 지운다. 지운 수.
    pub fn sweep_parts(&self, keep_history: &[String], now: std::time::SystemTime) -> usize {
        // 받을 행을 못 읽으면 쓸지 않는다(주인 있는 것을 지우지 않게).
        let Ok(mut keep) = self.store.download_blob_ids(None) else {
            return 0;
        };
        keep.extend(keep_history.iter().cloned());
        files::parts_sweep(&self.blobs_dir, &keep, now)
    }

    /// 아직 relay 에 나가지 못한 보낸 메시지를 큐에서 버리고 그 msg_id 를 돌려준다(로그아웃, #325). 코어가 [`Self::revoke_device`]
    /// 전에 불러 그 메시지들을 `failed` 로 기록한다 — 사람에게 "버린다"고 확인받은 것이 폐기 전에 나가지 않게.
    /// 응답을 기다리는 중이던 `send` 하나는 이미 나갔을 수 있다(그 `ack` 는 큐에 행이 없어도 `Inbound::Ack` 로 온다).
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn discard_unsent(&self) -> Result<Vec<String>> {
        self.store.discard_sends()
    }

    /// 이 기기를 relay 에서 폐기한다(`device.revoke`, #325). 큐에 이미 들어 있는 것(중단 status·공개 내림 등)이 **다 나간 뒤**
    /// 보낸다 — 다만 그 행이 [`Config::revoke_flush_wait`] 동안 한 칸도 못 나가면(막힌 맨 앞, #1087) 남은 것을 두고 보낸다.
    /// `device.revoked` 를 받으면 `Ok` 이고, 연결 루프는 그 뒤 다시 접속하지 않는다.
    ///
    /// # Errors
    /// 조직의 유일한 관리자의 마지막 기기 [`Error::LastAdmin`](묶음 5 — 다른 관리자를 먼저 세운다, 연결은 그대로),
    /// `timeout` 안에 응답이 없거나(오프라인) 보낸 뒤 응답 전에 연결이 끊기면 [`Error::Unreachable`] — 폐기됐을 수도 있다.
    pub async fn revoke_device(&self, timeout: Duration) -> Result<()> {
        self.revoke_self(false, timeout).await
    }

    /// 조직을 나간다(`member.leave`, 묶음 5 — 서버 relay 만): 내 기기 전부가 폐기되고 내 다른 기기도
    /// [`Inbound::RemovedFromAccount`]`{by: Left}` 를 받는다. [`Self::revoke_device`] 처럼 큐가 다 나간 뒤 보낸다.
    ///
    /// # Errors
    /// 유일한 관리자(조직에 나 말고 사람이 있을 때) [`Error::LastAdmin`], 로컬 relay [`Error::Unreachable`](relay 가 거절하고
    /// 응답이 없다 — 화면이 서버 relay 에서만 부른다), 시간 초과·끊김 [`Error::Unreachable`].
    pub async fn account_delete(&self, timeout: Duration) -> Result<()> {
        self.revoke_self(true, timeout).await
    }

    async fn revoke_self(&self, leave: bool, timeout: Duration) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.revoke
            .send((leave, tx))
            .map_err(|_| Error::Unreachable)?;
        self.wake.notify_one();
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            _ => Err(Error::Unreachable),
        }
    }

    /// 내 다른 기기(#339), 또는 조직 관리자면 같은 조직 사람의 기기(#355)를 relay 에서 끊는다(`device.revoke {device_id}`).
    /// 신뢰 상태와 무관하게 아는 기기면 보내고, 받을지는 relay 가 정한다.
    /// 큐를 기다리지 않고 접속 중이면 바로 보낸다. 한 번에 하나만 나간다(응답에 상관 필드가 없다). 결과의 `revoked` 표시는
    /// 뒤따르는 `directory.update` 로 온다.
    ///
    /// # Errors
    /// 이 기기 자신 [`Error::ThisDevice`], 모르는 기기·끊을 수 없는 기기(남의 기기인데 관리자 아님 — relay 도 같은 답) [`Error::UnknownDevice`],
    /// 등록 24시간 전의 나중 기기 [`Error::TooEarly`], 응답 전 끊김·시간 초과 [`Error::Unreachable`](결과를 모른다 — 다음
    /// 디렉터리로 판단).
    pub async fn revoke_other_device(&self, device_id: &str, timeout: Duration) -> Result<()> {
        if device_id == self.me.device_id {
            return Err(Error::ThisDevice);
        }
        // 아는 기기만 보낸다. 내 기기가 아니면 조직 관리자일 때만 relay 가 받는다(#355) — 판정은 relay 몫.
        let peer = self.store.peer(device_id)?.ok_or(Error::UnknownDevice)?;
        // 내 기기면 폐기 증명을 싣는다(묶음 22 §12-11 ⓐ) — 남의 기기(관리자)는 증명 없음.
        let proof = self
            .me
            .address
            .split_once('@')
            .filter(|(me, _)| *me == peer.user)
            .map(|(_, server)| keys::revoke_proof(&self.keys, server, device_id, self.clock.now()));
        match self
            .control(
                conn::Control::RevokeDevice {
                    device_id: device_id.to_owned(),
                    proof,
                },
                timeout,
            )
            .await?
        {
            conn::ControlAnswer::Done => Ok(()),
            conn::ControlAnswer::TooEarly => Err(Error::TooEarly),
            conn::ControlAnswer::LastAdmin => Err(Error::LastAdmin),
            _ => Err(Error::UnknownDevice),
        }
    }

    /// 모바일 검증: 이 기기의 푸시 토큰을 relay 에 등록한다(`push.register`). relay 는 기기당 한 행을 넣거나 바꾸고 salt·푸시
    /// 키를 늘 새로 만든다 — 받은 둘을 같이 저장해야 한다(앞 등록의 것은 이제 맞지 않는다).
    ///
    /// # Errors
    /// relay 가 받지 않음(`--mobile-push` 아님·토큰 꼴·앱 ID) [`Error::Refused`], 응답 전 끊김·시간 초과·relay 내부 오류
    /// [`Error::Unreachable`], 답의 salt·키 꼴이 틀림 [`Error::Crypto`].
    ///
    /// `off` 는 끈 알림 갈래(#845 §7-55 `chat`·`group`·`agents`·`invite`) — [`Inbound::Ready`] 의 `push_prefs` 가 참일 때만
    /// `Some` 으로 준다(옛 relay 는 모르는 칸을 거절).
    pub async fn push_register(
        &self,
        platform: PushPlatform,
        env: PushEnv,
        token: &str,
        app_id: &str,
        off: Option<&[String]>,
        timeout: Duration,
    ) -> Result<PushRegistration> {
        let req = format!(
            "push{}",
            PUSH_REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let c = conn::Control::PushRegister {
            req,
            platform: match platform {
                PushPlatform::Apns => "apns",
                PushPlatform::Fcm => "fcm",
            },
            env: match env {
                PushEnv::Sandbox => "sandbox",
                PushEnv::Prod => "prod",
            },
            token: token.to_owned(),
            app_id: app_id.to_owned(),
            off: off.map(<[String]>::to_vec),
        };
        match self.control(c, timeout).await? {
            conn::ControlAnswer::Push { salt, key } => {
                let salt = lodelai_crypto::encoding::decode_array::<16>(&salt, "push salt")?;
                let key = lodelai_crypto::encoding::decode_array::<32>(&key, "push key")?;
                Ok(PushRegistration {
                    salt: salt.to_vec(),
                    key: zeroize::Zeroizing::new(key),
                })
            }
            _ => Err(Error::Refused),
        }
    }

    /// #882 이 기기의 실시간 현황 받기(`push.live`) — 늘 지금 상태 전부. `on` 거짓이면 relay 가 두 토큰도 지운다. `start_token` =
    /// iOS 17.2+ push-to-start 토큰(16진), `activity` = 떠 있는 활동의 (갱신 토큰 16진, 시작 시각 RFC 3339). 그 기기의 `push.register`
    /// 행이 먼저 있어야 한다.
    ///
    /// # Errors
    /// relay 가 `own_live` 를 모름·push 행 없음·확인 전 기기 [`Error::Refused`], 응답 전 끊김·시간 초과·relay 내부 오류
    /// [`Error::Unreachable`].
    #[allow(clippy::too_many_arguments)]
    pub async fn push_live(
        &self,
        on: bool,
        start_token: Option<&str>,
        activity: Option<(&str, &str)>,
        items: bool,
        waits: bool,
        dialog: bool,
        timeout: Duration,
    ) -> Result<()> {
        let req = format!(
            "live{}",
            PUSH_REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let c = conn::Control::PushLive {
            req,
            on,
            start_token: start_token.map(str::to_owned),
            activity: activity.map(|(t, s)| (t.to_owned(), s.to_owned())),
            items,
            waits,
            dialog,
        };
        match self.control(c, timeout).await? {
            conn::ControlAnswer::Done => Ok(()),
            _ => Err(Error::Refused),
        }
    }

    /// 메일 확인 끊기(#577 §4): 걸기(`device.recover` → `device.recover_scheduled`), 건 쪽 취소(`device.recover_cancel` →
    /// `device.recover_canceled`), 대상 쪽 막기(`device.recover_block` → 이 기기에 `device.recover_against_ended`). 상태는 뒤따르는
    /// 디렉터리의 내 항목 `recovery` 로 온다. 이미 걸려 있으면 다시 걸기는 relay 가 멱등으로 답한다.
    ///
    /// # Errors
    /// relay 거절 [`Error::RecoverRefused`](이유 그대로), 형식 밖 [`Error::Refused`], 응답 전 끊김·시간 초과 [`Error::Unreachable`].
    pub async fn recover(&self, act: Recover, timeout: Duration) -> Result<()> {
        // #1516: 걸 때 끊길 대상(이 기기보다 먼저 든 내 기기)을 요청을 보내기 **전에** 적는다(`asked`) — 끊긴 뒤의 새 뿌리가
        // 답보다 먼저 처리돼도 「이 기기가 건 끊기」로 알아본다. 답이 오면 연결 루프가 relay 가 준 대상으로 확정하고 나머지를
        // 지운다([`outbox::Store::confirm_recover_targets`]). 걸기가 성공으로 끝나지 않으면(거절·답 없음) 미리 적은 줄을 지운다.
        let start = matches!(act, Recover::Start);
        if start {
            let me = self.me.address.split('@').next().unwrap_or_default();
            let older = keys::older_own_devices(&self.directory(), me, &self.me.device_id);
            self.store.note_recover_asked(&older)?;
        }
        let r = self.recover_send(act, timeout).await;
        if start && r.is_err() {
            self.store.forget_recover_asked()?;
        }
        r
    }

    async fn recover_send(&self, act: Recover, timeout: Duration) -> Result<()> {
        let c = match act {
            Recover::Start => conn::Control::Recover,
            Recover::Cancel => conn::Control::RecoverCancel,
            Recover::Block => conn::Control::RecoverBlock,
        };
        match self.control(c, timeout).await? {
            conn::ControlAnswer::Done => Ok(()),
            conn::ControlAnswer::RecoverRefused { reason, until } => {
                Err(Error::RecoverRefused { reason, until })
            }
            _ => Err(Error::Refused),
        }
    }

    /// #1516 쥔 내 기기 그룹 변경(없으면 — 또는 사람이 이미 받아들이기로 했으면 — 없음). 저장돼 있어 다시 켜도 같다.
    #[must_use]
    pub fn devices_held(&self) -> Option<own_hold::Held> {
        self.store
            .own_gate()
            .ok()
            .flatten()
            .filter(|r| r.approved.is_none())
            .and_then(|r| r.held)
    }

    /// #1516 쥔 것을 사람이 받아들였다(「내가 바꿨어요 — 반영」): 그때 본 모습(뿌리·이 기기 자격)을 받아들이기로 적는다. 반영은
    /// 다음 디렉터리에서 — 그것이 그 모습이면 반영되고, 다르면 다시 쥔다. 부른 쪽이 이어서 [`Self::request_directory`] 로
    /// 디렉터리를 다시 청한다(접속이 없으면 다음 접속의 디렉터리에서 같은 판정). 쥔 것이 없으면 `false`.
    ///
    /// # Errors
    /// sqlite 오류.
    ///
    /// `shown` = 사람이 카드에서 본 뿌리 기기(뿌리가 바뀐 갈래) — 받아들이는 것은 **그 뿌리만**이다. 누르는 사이 본 모습이 또
    /// 바뀌었으면(지금 쥔 뿌리가 그것과 다름) 아무것도 받아들이지 않고 `false`(카드는 새 모습으로 다시 선다).
    pub fn apply_devices_held(&self, shown: Option<&str>) -> Result<bool> {
        let Some(row) = self.store.own_gate()? else {
            return Ok(false);
        };
        let Some(h) = row.held.clone() else {
            return Ok(false);
        };
        let root_kind = h.kind == own_hold::Kind::Root;
        if (root_kind && shown != Some(h.root.as_str())) || (!root_kind && shown.is_some()) {
            return Ok(false);
        }
        if row.approved.is_none() {
            self.store.set_own_gate(&own_hold::Row {
                approved: Some((h.root, h.eligible)),
                ..row
            })?;
        }
        Ok(true)
    }

    /// 디렉터리를 다시 달라고 한다(`directory.list`) — 답은 [`Inbound::Directory`] 로 온다.
    ///
    /// # Errors
    /// 접속이 없어 `timeout` 안에 못 나감 [`Error::Unreachable`].
    pub async fn request_directory(&self, timeout: Duration) -> Result<()> {
        self.control(conn::Control::DirectoryList, timeout)
            .await
            .map(|_| ())
    }

    /// 조직 관리자 동작(#355): 조직 이름·팀 만들기·이름 바꾸기·빼기. 결과는 뒤따르는 디렉터리.
    ///
    /// # Errors
    /// 관리자 아님·모르는 id·이름 규칙 밖 [`Error::Refused`], 팀 이름 겹침 [`Error::NameTaken`], 응답 전 끊김·시간 초과
    /// [`Error::Unreachable`].
    pub async fn org_admin(&self, act: OrgAdmin, timeout: Duration) -> Result<()> {
        let c = match act {
            OrgAdmin::RenameOrg(n) => conn::Control::OrgRename(n),
            OrgAdmin::SetOrgColor(c) => conn::Control::OrgColor(c),
            OrgAdmin::SetOrgExternal(on) => conn::Control::OrgExternal(on),
            OrgAdmin::CreateTeam(n) => conn::Control::TeamCreate(n),
            OrgAdmin::RenameTeam { id, name } => conn::Control::TeamRename { id, name },
            OrgAdmin::DeleteTeam(id) => conn::Control::TeamDelete(id),
        };
        match self.control(c, timeout).await? {
            conn::ControlAnswer::Done => Ok(()),
            conn::ControlAnswer::NameTaken => Err(Error::NameTaken),
            conn::ControlAnswer::DeviceUnconfirmed => Err(Error::DeviceUnconfirmed),
            _ => Err(Error::Refused),
        }
    }

    /// #845 연락처 동작 하나. 요청은 relay 답(`link.sent`·한도)을 기다리고, 나머지는 답 프레임이 없어 보내면 끝이다(결과는
    /// 뒤따르는 디렉터리). relay 가 연락처를 아는지는 부르는 쪽이 `Ready.contacts` 로 가른다.
    ///
    /// # Errors
    /// 꼴 거절 [`Error::Refused`], 끊김·시간 초과·relay 내부 오류 [`Error::Unreachable`].
    pub async fn link(&self, act: LinkAct, timeout: Duration) -> Result<LinkDone> {
        static REQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let internal_ok = matches!(act, LinkAct::Block { .. } | LinkAct::Report { .. });
        let (frame, req) = match act {
            LinkAct::Request { email, user } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                let mut f = serde_json::json!({"t": "link.request", "req": req});
                if let Some(e) = email {
                    f["email"] = e.into();
                }
                if let Some(u) = user {
                    f["user"] = u.into();
                }
                (f, Some(req))
            }
            LinkAct::Answer { id, answer } => (
                serde_json::json!({"t": "link.answer", "id": id, "answer": answer}),
                None,
            ),
            LinkAct::Remove { peer, block } => {
                let mut f = serde_json::json!({"t": "link.remove", "peer": peer});
                if block {
                    f["block"] = true.into();
                }
                (f, None)
            }
            LinkAct::Unblock { peer } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                (
                    serde_json::json!({"t": "link.unblock", "req": req, "peer": peer}),
                    Some(req),
                )
            }
            LinkAct::Block { peer } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                (
                    serde_json::json!({"t": "link.block", "req": req, "peer": peer}),
                    Some(req),
                )
            }
            LinkAct::Report { mut frame } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                if !frame.is_object() {
                    return Err(Error::Message("report 프레임 꼴".into()));
                }
                frame["t"] = "report".into();
                frame["req"] = req.clone().into();
                (frame, Some(req))
            }
            LinkAct::Update { peer, task_ok } => (
                serde_json::json!({"t": "link.update", "peer": peer, "task_ok": task_ok}),
                None,
            ),
            LinkAct::Withdraw { id } => (serde_json::json!({"t": "link.withdraw", "id": id}), None),
            LinkAct::OrgInviteWithdraw { id } => (
                serde_json::json!({"t": "org.invite.withdraw", "id": id}),
                None,
            ),
            LinkAct::GroupInviteWithdraw { id } => (
                serde_json::json!({"t": "group.invite.withdraw", "id": id}),
                None,
            ),
            LinkAct::ContactLink { rotate } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                let t = if rotate {
                    "contact_link.rotate"
                } else {
                    "contact_link.get"
                };
                (serde_json::json!({"t": t, "req": req}), Some(req))
            }
            LinkAct::Preview { token } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                (
                    serde_json::json!({"t": "contact_link.preview", "req": req, "token": token}),
                    Some(req),
                )
            }
            LinkAct::Join { token } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                (
                    serde_json::json!({"t": "link.join", "req": req, "token": token}),
                    Some(req),
                )
            }
            LinkAct::OrgInvite { email } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                (
                    serde_json::json!({"t": "org.invite", "req": req, "email": email}),
                    Some(req),
                )
            }
            LinkAct::GroupInvite { group, email, user } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                let mut f = serde_json::json!({"t": "group.invite", "req": req, "group": group});
                if let Some(e) = email {
                    f["email"] = e.into();
                }
                if let Some(u) = user {
                    f["user"] = u.into();
                }
                (f, Some(req))
            }
            LinkAct::OrgAnswer { id, answer } => (
                serde_json::json!({"t": "org.invite.answer", "id": id, "answer": answer}),
                None,
            ),
            LinkAct::GroupAnswer { id, answer } => (
                serde_json::json!({"t": "group.invite.answer", "id": id, "answer": answer}),
                None,
            ),
            LinkAct::OrgExternalPreview => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                (
                    serde_json::json!({"t": "org.external.preview", "req": req}),
                    Some(req),
                )
            }
            LinkAct::ListPut {
                list_id,
                name,
                users,
            } => (
                serde_json::json!({"t": "list.put", "list_id": list_id, "name": name, "users": users}),
                None,
            ),
            LinkAct::ListDelete { list_id } => (
                serde_json::json!({"t": "list.delete", "list_id": list_id}),
                None,
            ),
            LinkAct::OrgCodeCheck { code } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                (
                    serde_json::json!({"t": "org.code.check", "req": req, "code": code}),
                    Some(req),
                )
            }
            LinkAct::OrgJoin { code, teams } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                let mut f = serde_json::json!({"t": "org.join", "req": req, "code": code});
                if !teams.is_empty() {
                    f["teams"] = teams.into();
                }
                (f, Some(req))
            }
            LinkAct::OrgCreate { name, setup_code } => {
                let req = format!(
                    "l{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                let mut f = serde_json::json!({"t": "org.create", "req": req, "name": name});
                if let Some(c) = setup_code {
                    f["setup_code"] = c.into();
                }
                (f, Some(req))
            }
            LinkAct::Mute { conv, until } => {
                let mut f = serde_json::json!({"t": "mute.set", "conv": conv});
                if let Some(u) = until {
                    f["until"] = u.into();
                }
                (f, None)
            }
            // 거절만 ref 로 온다 — 연결 루프가 `pin.` ref 의 error 를 [`Inbound::PinRefused`] 로 넘긴다. 제어는 보내고 바로 끝.
            LinkAct::Pin { conv, index } => {
                let req = format!(
                    "pin.{}",
                    REQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                );
                (
                    serde_json::json!({"t": "pin.set", "req": req, "conv": conv, "index": index}),
                    None,
                )
            }
            LinkAct::RemovedFromSeen => (serde_json::json!({"t": "removed_from.seen"}), None),
        };
        match self
            .control(conn::Control::Link { frame, req }, timeout)
            .await?
        {
            conn::ControlAnswer::Done | conn::ControlAnswer::LinkSent { unknown: false } => {
                Ok(LinkDone::Sent)
            }
            conn::ControlAnswer::LinkSent { unknown: true } => Ok(LinkDone::UnknownUser),
            conn::ControlAnswer::LinkLimited { until } => Ok(LinkDone::Limited { until }),
            conn::ControlAnswer::Internal if internal_ok => Ok(LinkDone::Internal),
            conn::ControlAnswer::ContactLink { token } => Ok(LinkDone::Token(token)),
            conn::ControlAnswer::LinkPreview(v) => Ok(LinkDone::Preview(v)),
            conn::ControlAnswer::LinkFrame(v) => Ok(LinkDone::Frame(v)),
            // §7-46 확인 안 된 기기(relay 는 ref 없는 error 로 — 기다리는 제어 하나에 붙는다).
            conn::ControlAnswer::DeviceUnconfirmed => Err(Error::DeviceUnconfirmed),
            _ => Err(Error::Refused),
        }
    }

    /// 초대 코드 발급(#355, 조직 관리자만 — 묶음 5 는 이메일에 묶지 않는다). `(token, expires_at)`.
    ///
    /// # Errors
    /// 관리자 아님 [`Error::Refused`], 발급 상한 [`Error::RateLimited`], 끊김·시간 초과 [`Error::Unreachable`].
    pub async fn create_invite(&self, timeout: Duration) -> Result<(String, String)> {
        match self
            .control(conn::Control::InviteCreate(None), timeout)
            .await?
        {
            conn::ControlAnswer::Invite { token, expires_at } => Ok((token, expires_at)),
            conn::ControlAnswer::RateLimited => Err(Error::RateLimited),
            // 확인 전 관리자 기기(#737)는 relay 가 막는다 — 엉뚱한 '이미 처리됨' 대신 맞는 문구로(#748).
            conn::ControlAnswer::DeviceUnconfirmed => Err(Error::DeviceUnconfirmed),
            _ => Err(Error::Refused),
        }
    }

    /// 같은 조직 사람을 내보낸다(`member.remove`, 묶음 5, 관리자만). 결과는 뒤따르는 디렉터리(그 사람이 빠진다).
    ///
    /// # Errors
    /// 관리자 아님·자기 자신·조직 밖·대상이 관리자(먼저 [`Self::set_admin`] 으로 뺀다)·이미 내보낸 사람 [`Error::Refused`],
    /// 끊김·시간 초과 [`Error::Unreachable`].
    pub async fn member_remove(&self, user: &str, timeout: Duration) -> Result<()> {
        match self
            .control(conn::Control::MemberRemove(user.to_owned()), timeout)
            .await?
        {
            conn::ControlAnswer::Done => Ok(()),
            conn::ControlAnswer::DeviceUnconfirmed => Err(Error::DeviceUnconfirmed),
            _ => Err(Error::Refused),
        }
    }

    /// 관리자 폐기(`member.revoke_device`, #737): 같은 조직 다른 사람이 건 메일 확인 끊기의 대상(옛) 기기를 지금 끊는다.
    /// 결과는 뒤따르는 디렉터리(그 사람의 `recovery` 가 끝나고 그 기기가 빠진다).
    ///
    /// # Errors
    /// 확인 안 된 이 기기 [`Error::DeviceUnconfirmed`], 관리자 아님·자기 자신·조직 밖·걸기 없음·대상 아님 [`Error::Refused`],
    /// 끊김·시간 초과 [`Error::Unreachable`].
    pub async fn member_revoke_device(
        &self,
        user: &str,
        device_id: &str,
        timeout: Duration,
    ) -> Result<()> {
        match self
            .control(
                conn::Control::MemberRevokeDevice {
                    user: user.to_owned(),
                    device_id: device_id.to_owned(),
                },
                timeout,
            )
            .await?
        {
            conn::ControlAnswer::Done => Ok(()),
            conn::ControlAnswer::DeviceUnconfirmed => Err(Error::DeviceUnconfirmed),
            _ => Err(Error::Refused),
        }
    }

    /// 관리자 주기·빼기(`org.admin {user, admin}`, 묶음 5, 관리자만 — 자기 자신도 뺄 수 있다). 지금 디렉터리에서 이미 그
    /// 상태면 보내지 않고 `Ok`(relay 도 멱등이라 방송이 없다).
    ///
    /// # Errors
    /// 관리자 아님·조직 밖·내보낸 사람 [`Error::Refused`], 관리자가 0명이 됨 [`Error::LastAdmin`], 끊김·시간 초과
    /// [`Error::Unreachable`].
    pub async fn set_admin(&self, user: &str, admin: bool, timeout: Duration) -> Result<()> {
        let now = self
            .directory()
            .get("org")
            .and_then(|o| o.get("admins"))
            .and_then(Value::as_array)
            .map(|a| a.iter().any(|u| u.as_str() == Some(user)));
        if now == Some(admin) {
            return Ok(());
        }
        match self
            .control(
                conn::Control::SetAdmin {
                    user: user.to_owned(),
                    admin,
                },
                timeout,
            )
            .await?
        {
            conn::ControlAnswer::Done => Ok(()),
            conn::ControlAnswer::LastAdmin => Err(Error::LastAdmin),
            conn::ControlAnswer::DeviceUnconfirmed => Err(Error::DeviceUnconfirmed),
            _ => Err(Error::Refused),
        }
    }

    /// #877 조직 나가기(`org.leave`): 계정·기기는 그대로 두고 조직에서만 빠져 새 개인 공간으로 옮긴다. 성공하면 relay 가
    /// `org_changed` 로 닫고 이 클라이언트가 곧바로 다시 붙는다(개인 공간 디렉터리). 큐를 기다리지 않는다.
    ///
    /// # Errors
    /// 유일한 관리자 [`Error::LastAdmin`], 조직에 있지 않음·옛 relay [`Error::Refused`], 승인 전 기기
    /// [`Error::DeviceUnconfirmed`], 끊김·시간 초과 [`Error::Unreachable`](결과를 모른다 — 다음 디렉터리로 판단).
    pub async fn org_to_personal(&self, timeout: Duration) -> Result<()> {
        match self.control(conn::Control::OrgLeave, timeout).await? {
            conn::ControlAnswer::Done => Ok(()),
            conn::ControlAnswer::LastAdmin => Err(Error::LastAdmin),
            conn::ControlAnswer::DeviceUnconfirmed => Err(Error::DeviceUnconfirmed),
            _ => Err(Error::Refused),
        }
    }

    ///
    /// # Errors
    /// 관리자 아님·로컬 relay [`Error::Refused`], 확인 안 된 이 기기 [`Error::DeviceUnconfirmed`](#909), 응답 형식 `Error::Relay`,
    /// 끊김·시간 초과 [`Error::Unreachable`].
    pub async fn server_status(
        &self,
        timeout: Duration,
    ) -> Result<lodelai_protocol::generated::ws::ServerStatus> {
        server_status_answer(self.control(conn::Control::ServerStatus, timeout).await?)
    }

    /// 내 프로필 사진을 바꾼다(묶음 15 B9, ADR 0009 §8). 코어가 정사각 256 PNG 로 다시 인코딩한 바이트를 넘긴다. 큐에 넣기만
    /// 한다 — 지우기와 같은 큐 키(`profile.avatar`)라 마지막 의도만 남고 차례대로 간다(계약 856eb04c). 성공은 directory.update
    /// 의 내 `people[].avatar`, relay 거절은 [`Inbound::AvatarFailed`], 끊기면 다음 연결에서 다시.
    ///
    /// # Errors
    /// PNG 시그니처가 아니거나 비었거나 `AVATAR_MAX_BYTES` 를 넘으면 [`Error::Message`](넣지 않음), sqlite 오류.
    pub fn set_avatar(&self, png: &[u8]) -> Result<()> {
        Self::check_avatar_png(png)?;
        self.store
            .push_avatar(&lodelai_crypto::encoding::encode(png))?;
        self.wake.notify_one();
        Ok(())
    }

    /// 내 프로필 기본 이미지를 고른다(`profile.update{look}`, #874). `None` 이면 기본으로. 사진과 같은 큐 키 — 마지막 고른 것이
    /// 이긴다(값을 고르면 relay 가 사진도 지우니 앞의 사진 올리기는 버려도 같다). 성공 응답은 없고 directory.update 에서 내
    /// `look`(값이면 `avatar` 빠짐)으로 따라온다. relay 가 look 을 아는지는 부르는 쪽이 `Ready.look` 으로 가른다.
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn set_look(&self, look: Option<&serde_json::Value>) -> Result<()> {
        let f = serde_json::json!({"t": "profile.update", "look": look});
        self.store.push(
            outbox::AVATAR_KEY,
            "profile",
            None,
            None,
            &f.to_string(),
            true,
        )?;
        self.wake.notify_one();
        Ok(())
    }

    /// 내 프로필 사진을 지운다(`profile.update{avatar: null}`, 묶음 15 §2). [`Self::set_avatar`] 와 같은 큐 키 — 올리던 사진이
    /// 있으면 그 PUT 이 끝난 뒤 간다. 성공 응답은 없고 directory.update 에서 내 `avatar` 가 빠진다.
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn clear_avatar(&self) -> Result<()> {
        let f = serde_json::json!({"t": "profile.update", "avatar": null});
        self.store.push(
            outbox::AVATAR_KEY,
            "profile",
            None,
            None,
            &f.to_string(),
            true,
        )?;
        self.wake.notify_one();
        Ok(())
    }

    /// 조직 사진을 바꾼다(#554 — 관리자만). [`Self::set_avatar`] 와 같은 검사·큐 규칙, 큐 키는 `org.avatar`. 성공은
    /// directory.update 의 `org.avatar`, relay 거절은 [`Inbound::AvatarFailed`]`{org: true}`.
    ///
    /// # Errors
    /// PNG 시그니처가 아니거나 비었거나 `AVATAR_MAX_BYTES` 를 넘으면 [`Error::Message`](넣지 않음), sqlite 오류.
    pub fn set_org_avatar(&self, png: &[u8]) -> Result<()> {
        Self::check_avatar_png(png)?;
        self.store
            .push_org_avatar(&lodelai_crypto::encoding::encode(png))?;
        self.wake.notify_one();
        Ok(())
    }

    /// 조직 사진을 지운다(`org.update{avatar: null}`, #554). [`Self::set_org_avatar`] 와 같은 큐 키.
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn clear_org_avatar(&self) -> Result<()> {
        let f = serde_json::json!({"t": "org.update", "avatar": null});
        self.store.push(
            outbox::ORG_AVATAR_KEY,
            "org",
            None,
            None,
            &f.to_string(),
            true,
        )?;
        self.wake.notify_one();
        Ok(())
    }

    fn check_avatar_png(png: &[u8]) -> Result<()> {
        const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let max = lodelai_protocol::constants::AVATAR_MAX_BYTES;
        if !png.starts_with(&PNG_SIG) || png.len() as u64 > max {
            return Err(Error::Message(format!(
                "프로필 사진은 PNG {max}바이트 이하"
            )));
        }
        Ok(())
    }

    /// 같은 조직 사람의 프로필 사진(디렉터리 `people[].avatar` 의 blob_id)을 받는다. 받은 평문 바이트 그대로
    /// (`AVATAR_MAX_BYTES` 이하) — 디코딩·검사는 호출자.
    ///
    /// # Errors
    /// 연결 없음·끊김·시간 초과 [`Error::Unreachable`], relay 거절(다른 조직·없는 사진) [`Error::Relay`].
    pub async fn fetch_avatar(&self, blob_id: &str, timeout: Duration) -> Result<Vec<u8>> {
        // 디렉터리(relay)가 준 값이 HTTP 요청 줄에 들어간다(리뷰 ③).
        if !files::is_blob_id(blob_id) {
            return Err(Error::Relay("protocol".into()));
        }
        let (done, rx) = oneshot::channel();
        self.avatar_get
            .send(files::AvatarFetch {
                blob_id: blob_id.to_owned(),
                done,
            })
            .map_err(|_| Error::Unreachable)?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            _ => Err(Error::Unreachable),
        }
    }

    /// #881 지난 대화 조각 하나를 `to_device`(내 다른 기기)만 받게 올린다. 조각 키로 봉한 암호문만 relay 에 간다.
    ///
    /// # Errors
    /// 연결 없음·끊김·시간 초과 [`Error::Unreachable`], relay 거절은 코드 그대로 [`Error::Relay`](`quota`·`daily_quota`·
    /// `storage_full`·`protocol`·`rate_limited`·`put_<상태>`), 그 밖 [`Error::Message`].
    pub async fn history_put(
        &self,
        to_device: &str,
        key: zeroize::Zeroizing<[u8; 32]>,
        plain: Vec<u8>,
        timeout: Duration,
    ) -> Result<files::HistoryBlob> {
        let (done, rx) = oneshot::channel();
        self.history_ops
            .send(files::HistoryOp::Put {
                to_device: to_device.to_owned(),
                key,
                plain,
                done,
            })
            .map_err(|_| Error::Unreachable)?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            _ => Err(Error::Unreachable),
        }
    }

    /// #881 내 앞으로 온 지난 대화 조각을 받아 연다(크기·SHA-256·AEAD 확인). 풀린 크기 `max_plain` 을 넘으면 받지 않는다.
    ///
    /// # Errors
    /// 연결 없음·끊김·시간 초과 [`Error::Unreachable`], relay 거절 [`Error::Relay`], 못 여는 조각 [`Error::Message`].
    pub async fn history_get(
        &self,
        blob: files::HistoryBlob,
        key: zeroize::Zeroizing<[u8; 32]>,
        max_plain: u64,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let (done, rx) = oneshot::channel();
        self.history_ops
            .send(files::HistoryOp::Get {
                blob,
                key,
                max_plain,
                done,
            })
            .map_err(|_| Error::Unreachable)?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            _ => Err(Error::Unreachable),
        }
    }

    /// #881 조각을 relay 에서 지운다(`blob.fetched`) — 받아 들인 뒤, 또는 올린 기기가 남은 조각을 치울 때. 연결이 없으면
    /// 버린다(relay 가 24시간 뒤 지운다).
    pub fn history_fetched(&self, blob_id: &str) {
        if files::is_blob_id(blob_id) {
            let _ = self.history_ops.send(files::HistoryOp::Fetched {
                blob_id: blob_id.to_owned(),
            });
        }
    }

    /// #870 own_state 를 받을 내 다른 기기 — 확인 끝난(self 그룹 잎 자격, 받는 쪽 거름과 같은 판정) 기기 중 이 기기 빼고.
    /// 디렉터리 전이면 빈 목록.
    #[must_use]
    pub fn own_devices(&self) -> Vec<String> {
        let (user, server) = self
            .me
            .address
            .split_once('@')
            .unwrap_or((self.me.address.as_str(), ""));
        let d = self.directory();
        let dir = keys::DirView::new(&d, server).with_former(&self.store);
        // 실기 확인 11-09(새 계정 휴대폰 탭 안 생김): 서명 직후엔 확인은 끝났어도 아직 self 그룹 잎이 아니다 — 그때 봉한
        // 흘림은 받는 쪽이 그 epoch 키가 없어 조용히 버리고, 장이 안 바뀌면 다시 안 간다. 잎이 된 기기만 센다(Add 가
        // merge 된 뒤 목록이 바뀌어 코어가 그때 다시 보낸다). self 그룹이 없으면(MLS 아님·아직 없음) 흘림도 못 봉하니 빈 목록.
        let leaves: Vec<String> = self
            .mls_state
            .as_deref()
            .and_then(|m| mls_conn::load(m, &mls::self_group_id(user)))
            .map(|g| {
                mls_conn::leaf_devices(&g)
                    .into_iter()
                    .map(|(_, d)| d)
                    .collect()
            })
            .unwrap_or_default();
        let mut out: Vec<String> = mls_rules::roots_in(&dir, user)
            .eligible
            .into_iter()
            .filter(|id| *id != self.me.device_id && leaves.contains(id))
            .collect();
        out.sort();
        out
    }

    /// 내 다른 기기 하나에 흘린다(`own_stream`, #870). 받는 기기마다 줄 세워 relay 짝 예산(초당 바이트·프레임) 안에서 순서대로
    /// 내보낸다(#1042 — 넘으면 relay 가 답 없이 버리므로). 끊기거나 relay 가 own 을 모르면 줄째 버린다(받는 쪽이 다음 keyframe·
    /// own_sync 로 잇는다). `checkpoint` 면 보낸 seq 를 저장한다(keyframe 때 — 다시 켜도 seq 가 줄지 않게).
    ///
    /// 줄에 못 넣었으면 [`own_pace::Push::Dropped`] — 한 프레임이 [`own_stream::PLAIN_MAX`] 를 넘거나 그 기기 줄이
    /// [`own_pace::QUEUE_MAX_BYTES`](예산 3초 치)를 넘을 때. 부른 쪽이 안다(조용히 버리지 않는다). 넘침 warn 은 넘치기 시작할 때
    /// 한 번만(`first`) — 오래 끊긴 채 쌓여도 로그가 쏟아지지 않게, 그 뒤는 셈만.
    pub fn own_stream(&self, to_device: &str, data: Vec<u8>, checkpoint: bool) -> own_pace::Push {
        let (r, dropped) = {
            let mut p = self
                .own_pace
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let r = p.push(conn::OwnStreamOut {
                to_device: to_device.to_owned(),
                data,
                checkpoint,
            });
            (r, p.dropped)
        };
        match r {
            own_pace::Push::Queued => {
                let _ = self.own_stream.send(conn::OwnOut::Paced);
            }
            own_pace::Push::Dropped { first: true } => {
                tracing::warn!(
                    to_device,
                    dropped,
                    "own_stream: 줄이 넘쳐 넣지 못함(넘치는 동안 다시 알리지 않음)"
                );
            }
            own_pace::Push::Dropped { first: false } => {}
        }
        r
    }

    /// #1101 그 기기 앞 흘림 줄에 아직 안 나간 봉인 바이트(밀린 양). 화면처럼 계속 새로 만드는 쪽이 밀린 동안 만들지 않게 묻는다.
    #[must_use]
    pub fn own_stream_backlog(&self, to_device: &str) -> u64 {
        self.own_pace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .backlog(to_device)
    }

    /// '승인 기다림'(`own_alert`, #870) — 내 맥에 사람 손을 기다리는 카드가 새로 생겼다. relay 가 붙지 않은 내 다른 기기에
    /// 고정 문구 푸시를 보낸다(에이전트 이름·내용 없음, 기기마다 1분에 1번). 큐에 넣지 않는다 — 끊겨 있거나 own 을 모르는
    /// relay 면 버린다.
    pub fn own_alert(&self) {
        let _ = self
            .own_stream
            .send(conn::OwnOut::Alert(tokio::time::Instant::now()));
    }

    /// 사용량 한도 가까움(`own_alert{kind:"usage"}`, #890) — relay 가 붙지 않은 내 다른 기기에 고정 문구 푸시(이름·숫자 없음,
    /// 기기마다 종류별 1분에 1번). relay 가 기능 표시 `own_alert_kinds` 를 알릴 때만 보낸다 — 모르는 relay 에 보내면 종류 없는
    /// '승인 기다림' 문구로 나간다. 큐에 넣지 않고, 끊겨 있으면 버린다(다시 붙은 뒤에도 안 보냄 — 값은 own_state 로 보인다).
    pub fn own_alert_usage(&self) {
        let _ = self.own_stream.send(conn::OwnOut::UsageAlert);
    }

    /// 에이전트 문제(`own_alert{kind:"trouble"}`, #1249) — 내 맥의 에이전트 하나가 요청을 처리하지 못하는 상태가 됐다(로그인
    /// 끊김·사용량 한도·서버 오류를 가르지 않는다 — relay 는 사유를 모른다). relay 가 `own_alert_trouble` 을 알릴 때만
    /// 보낸다. 다른 종류와 달리 **끊긴 사이 것을 버리지 않는다**: 하나를 쥐고 다음 접속 때 보낸다(한 원인에 한 번이라
    /// 버리면 영영 조용하다). 그 사이 풀렸으면 [`Self::own_alert_trouble_drop`].
    pub fn own_alert_trouble(&self) {
        self.trouble
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.own_stream.send(conn::OwnOut::Trouble);
    }

    /// 내 글이 안 들어감(`own_alert{kind:"undelivered"}`, #2137) — 주인이 내 기기에서 직접 쓴 글이 이 맥의 에이전트에 들어가지
    /// 못하고 끝났다. relay 가 붙지 않은 내 기기 가운데 그 문구를 아는 것에만 고정 문구 푸시를 보낸다(어느 에이전트·어느 글·
    /// 까닭은 싣지 않는다, 기기마다 1분에 1번). relay 가 `own_alert_undelivered` 를 알릴 때만. 「에이전트 문제」처럼 끊긴 사이
    /// 것을 버리지 않고 하나를 쥐었다 다음 접속 때 보낸다.
    pub fn own_alert_undelivered(&self) {
        self.undelivered
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.own_stream.send(conn::OwnOut::Undelivered);
    }

    /// 맥 작업 화면에서 기다림(`own_alert{kind:"waiting"}`, #2338) — 이 맥의 에이전트가 휴대폰이 답할 카드가 없는 작업 화면
    /// 기다림(질문·작업 화면 창·폴더 신뢰·시작 확인)에 60초 넘게 멈췄다(판정·한 기다림에 한 번은 코어). relay 가 붙지 않은 내
    /// 기기 가운데 그 문구를 알고 그 기다림을 보이는 현황이 떠 있지 않은 것에만 고정 문구 푸시를 보낸다(기기마다 10분 묶음).
    /// relay 가 `own_alert_waiting` 을 알릴 때만. 끊긴 사이 것은 하나를 쥐었다 다음 접속 때 보낸다.
    pub fn own_alert_waiting(&self) {
        self.waiting
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.own_stream.send(conn::OwnOut::Waiting);
    }

    /// 맥이 켜져 밀린 글이 감(`own_alert{kind:"mac_back_sent"}`, #2450 ⑤) — 이 맥이 꺼져 있던 동안 쌓인 내 글을 붙은 뒤 받아
    /// 넣었다(판정·묶어서 한 번은 코어). relay 가 붙지 않은 내 기기 가운데 그 문구를 아는 것에만 고정 문구 푸시를 보낸다(기기마다
    /// 1분 상한). relay 가 `own_alert_mac_back` 을 알릴 때만. 끊긴 사이 것은 하나를 쥐었다 다음 접속 때 보낸다.
    pub fn own_alert_mac_back_sent(&self) {
        self.mac_back_sent
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.own_stream.send(conn::OwnOut::MacBackSent);
    }

    /// #2450 ⑤ 지금 붙은 relay 가 `own`·`own_alert_mac_back` 을 다 알리나 — 맥은 참일 때만 caps `notify_back` 을 싣는다(맥과
    /// 휴대폰은 같은 relay 라 휴대폰은 그 caps 하나로 「켜지면 알려 드려요」 꼬리를 가른다). 마지막 접속 기준, 붙기 전엔 거짓.
    pub fn own_alert_mac_back_known(&self) -> bool {
        self.mac_back_known
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// #2439 지금 붙은 relay 가 `own`·`own_control_files` 를 다 알리나 — 맥은 참일 때만 caps `type_files` 를 싣고, 휴대폰은 그
    /// caps 가 없으면 대화 보기 입력 줄에 그림 넣기를 그리지 않는다. 마지막 접속 기준, 붙기 전엔 거짓.
    pub fn own_control_files_known(&self) -> bool {
        self.own_files_known
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// #2593 지금 붙은 relay 가 `own`·`own_read` 를 다 알리고 이 앱이 own_read 를 받는다(설정 `own_read`) — 곧 이 연결이
    /// hello.own_read 를 실었나. 코어는 참일 때만 own_read 를 보낸다(표시 없는 relay 에선 읽음이 기기 로컬 그대로). 마지막 접속 기준,
    /// 붙기 전엔 거짓.
    pub fn own_read_known(&self) -> bool {
        self.own_read_known
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// #2439 그 글의 받을 첨부를 받지 않고 relay 에서 치운다 — 받을 대기열에서 지우고(=[`Self::drop_downloads`]) 그 첨부마다
    /// `blob.fetched` 를 보낸다(relay 는 그 글의 수신 기기가 모두 받았거나 치웠으면 바로 지운다). 내게 온 own_control 첨부가
    /// 이 기기 몫이 아니거나(대상 아닌 기기) 맥이 받기를 거절했을 때 코어가 부른다. 연결이 없으면 fetched 는 버려지고 relay 가 그
    /// 글이 만료될 때 지운다. 지운 대기열 수.
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn decline_downloads(&self, msg_id: &str) -> Result<usize> {
        let ids = self.store.download_blob_ids(Some(msg_id))?;
        let n = self.drop_downloads(msg_id)?;
        for id in &ids {
            self.history_fetched(id);
        }
        Ok(n)
    }

    /// 맥이 켜져 에이전트를 열 수 있음(`own_alert{kind:"mac_back_launch"}`, #2450 ⑤) — 휴대폰이 꺼진 맥 때문에 못 연 에이전트
    /// 누름(「켜지면 알려 줘」)을 이 맥이 붙어 받았다(판정·한 번은 코어). 나머지 규칙은 [`Self::own_alert_mac_back_sent`] 와 같다.
    pub fn own_alert_mac_back_launch(&self) {
        self.mac_back_launch
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.own_stream.send(conn::OwnOut::MacBackLaunch);
    }

    /// 쥐고 있던 「맥 작업 화면에서 기다림」 알림을 내린다(#2338) — 못 보낸 사이에 그 기다림이 다 풀렸다.
    pub fn own_alert_waiting_drop(&self) {
        self.waiting
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// 쥐고 있던 「에이전트 문제」 알림을 내린다(#1249) — 못 보낸 사이에 문제가 다 풀렸다.
    pub fn own_alert_trouble_drop(&self) {
        self.trouble
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// 실시간 현황(`own_live`, #882) — 이 맥의 에이전트 합(처리 중·승인 기다림·질문 기다림 수, 가장 오래된 처리 시작 시각).
    /// 이름·글 없는 숫자만. relay 가 기능 표시 `own_live` 를 알릴 때만 보내고, 큐에 넣지 않는다(끊겨 있으면 버림 — 다시 붙으면
    /// relay 가 `own_live.want` 를 다시 알리고 코어가 지금 값을 다시 보낸다).
    pub fn own_live(&self, live: conn::OwnLive) {
        let _ = self.own_stream.send(conn::OwnOut::Live(live));
    }

    /// 제어 요청 하나를 보내고 응답을 기다린다(한 번에 하나 — 연결 루프가 직렬화한다).
    /// 입력 중 표시(`typing{to, on}`, 묶음 36 #613). 큐에 넣지 않는다 — 연결 중이면 바로, 끊겨 있으면 다음 접속 때 버린다.
    /// `to` = 사람 또는 그룹 주소. 갱신 주기(3초)·멈춤(5초)은 부르는 쪽(코어)이 정한다. relay 가 범위 밖·판 11 아래 상대를 거른다.
    pub fn typing(&self, to: &str, on: bool) {
        let _ = self
            .typing
            .send(serde_json::json!({"t": "typing", "to": to, "on": on}));
    }

    async fn control(&self, c: conn::Control, timeout: Duration) -> Result<conn::ControlAnswer> {
        let (tx, rx) = oneshot::channel();
        self.control.send((c, tx)).map_err(|_| Error::Unreachable)?;
        match tokio::time::timeout(timeout, rx).await {
            // relay 내부 오류는 거절이 아니다 — 결과를 모르니 닿지 않은 것과 같게(다시 시도).
            Ok(Ok(conn::ControlAnswer::Internal)) | Ok(Err(_)) | Err(_) => Err(Error::Unreachable),
            Ok(Ok(a)) => Ok(a),
        }
    }

    /// 사람이 지문을 대조해 방금 승인한 **내** 다른 기기(M1 주인 앱의 기기 추가, #339 설계 4)를 미리 `trusted` 로 심는다 —
    /// 그 등록이 부르는 directory.update 에서 "새 기기 추가됨" 카드가 다시 뜨지 않게. 등록 **전에** 부른다(디렉터리가 응답보다
    /// 먼저 올 수 있다). 이미 아는 기기면 그대로 두고 `false`. 새로 심었는데 등록이 실패하면 [`Self::forget_planted_device`].
    ///
    /// # Errors
    /// 내 사용자가 아님 [`Error::UnknownDevice`], sqlite 오류.
    pub fn plant_own_device(&self, info: &register::DeviceInfo) -> Result<bool> {
        if self.me.address.split('@').next() != Some(info.user.as_str()) {
            return Err(Error::UnknownDevice);
        }
        // 주인이 연결 코드로 승인(human). `planted` = 아직 디렉터리에 나온 적 없음 — 그 전에 오는 디렉터리가 '목록에 없으면
        // 폐기'로 덮지 않게(keys::learn). 처음 목록에 나오면 지운다. 행과 근거를 한 문장에 넣는다 — 따로 쓰면 그 사이 늦게 온
        // 디렉터리가 근거 없는 행을 revoked 로 바꿔 forget 이 못 지운다(시험 흔들림, 10-27).
        self.store.insert_peer_with_basis(
            &Peer {
                device_id: info.device_id.clone(),
                user: info.user.clone(),
                ed25519: info.ed25519.clone(),
                x25519: info.x25519.clone(),
                trust: Trust::Trusted,
                first_contact: false,
            },
            &[keys::planted_basis(keys::wall_ms()), "human".to_owned()],
        )
    }

    /// 그룹에 보내기 전 검사(묶음 16 §24.5·§24.7 — 화면이 글을 입력칸에 남긴 채 이유를 보이게). `enqueue` 가 그룹 맥락
    /// 메시지에 쓰는 판정과 같고, 아무것도 넣지 않는다. 돌려주는 값: 감쌀 수신 기기 수(나 포함 지금 멤버의 신뢰 기기).
    ///
    /// # Errors
    /// 모르는 그룹·내가 멤버 아님 [`Error::NotGroupMember`], [`Error::GroupStale`], 믿음 기다림 [`Error::GroupWaitingTrust`],
    /// 64 초과 [`Error::TooManyDevices`], sqlite 오류.
    pub fn group_send_check(&self, gid: &str) -> Result<usize> {
        // 묶음 22: MLS 그룹이면 그 잎 수(받을 기기는 relay 가 잎으로 정한다).
        if let Some(m) = &self.mls_state {
            if let Some(g) = mls_conn::load(m, gid.as_bytes()) {
                return Ok(g.members().count().saturating_sub(1));
            }
            // 다시 드는 중(로컬 그룹을 버리고 external commit 을 기다림) — 글은 다시 들기 행 뒤에 줄 선다(기다림 까닭
            // GroupRejoin). 받을 기기 수는 아직 모른다(0). [`Self::group`] 은 그동안 `None` 이다.
            if conn::rejoin_queued(&self.store, gid) {
                return Ok(0);
            }
            // 만드는 중(만들기 행이 아직 큐에 — g025c 짧은 상한): 글은 만들기 행 뒤에 줄 선다. [`Self::group`] 은 그동안 `None`.
            if conn::create_queued(&self.store, gid) {
                return Ok(0);
            }
        }
        Err(Error::NotGroupMember)
    }

    /// '지금 끊기'(#577 §3) 동안 그룹 응용 글을 받지 않는다(`true`) / 다시 받는다(`false`, 끊기 실패). 받지 않은 글은 ack 하지
    /// 않아 relay 큐에 남는다 — 폐기 때 relay 가 보낸 쪽에 `recipient_device_changed` 를 주고, 보낸 쪽은 새 기기가 든 뒤 다시
    /// 보낸다(눌렀는데 폐기 전 틈에 옛 기기가 받아 끝나 버리는 조용한 유실을 막음). 다시 접속해도 유지된다. Handshake 는 그대로.
    /// 풀면 바로 다시 접속해 그동안 받지 않은 글을 받는다.
    pub fn hold_group_deliveries(&self, hold: bool) {
        use std::sync::atomic::Ordering;
        if self.holding.swap(hold, Ordering::SeqCst) && !hold {
            // 연결이 살아 있는 채 풀면(LastAdmin 등) 받지 않은 글이 다음 재접속까지 묶인다 — 지금 다시 접속한다.
            self.unheld.store(true, Ordering::SeqCst);
            self.wake.notify_one();
        }
    }

    /// 이 기기가 든 MLS 그룹 중 `device` 가 아직 잎이 아닌 것의 수(#577 '지금 끊기' — 옛 기기는 새 기기를 다 넣을 때까지
    /// 기다렸다 끊는다). MLS 가 아니면 0.
    #[must_use]
    pub fn groups_missing_leaf(&self, device: &str) -> usize {
        let Some(m) = &self.mls_state else {
            return 0;
        };
        mls_conn::groups_missing_leaf(m, device)
    }

    /// 이 사람(`user`, 나면 내 기기 대화)과의 1:1 MLS 그룹이 이 기기에 있나(시작했거나 Welcome 으로 들었다). MLS 가 아니면 `false`.
    #[must_use]
    pub fn has_pair_group(&self, user: &str) -> bool {
        let Some(m) = &self.mls_state else {
            return false;
        };
        let me = self.me.address.split('@').next().unwrap_or_default();
        mls_conn::load(m, &mls_conn::conv(me, user).gid).is_some()
    }

    /// 그룹 로컬 상태(묶음 16 §3). 모르는 그룹이면 `None`.
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn group(&self, gid: &str) -> Result<Option<GroupState>> {
        // 묶음 22: MLS 그룹이 있으면 그것에서(잎·0xF0A1·확정 seq).
        if let Some(m) = &self.mls_state {
            let dir = keys::DirView::new(
                &self
                    .directory
                    .read()
                    .map(|d| d.clone())
                    .unwrap_or(Value::Null),
                self.me.address.split_once('@').map_or("", |(_, s)| s),
            )
            .with_former(&self.store);
            let server = self.me.address.split_once('@').map_or("", |(_, s)| s);
            return Ok(mls_conn::group_state(m, &dir, gid, server));
        }
        Ok(None)
    }

    /// [`Self::plant_own_device`] 로 심었지만 등록하지 못한 기기를 지운다(디렉터리에 나타나지 않았을 때만 — 이미 배웠으면 둔다).
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn forget_planted_device(&self, device_id: &str) -> Result<()> {
        self.store.remove_trusted_peer(device_id)
    }

    /// 원격 relay 관리자가 동료·자기 다른 맥을 등록한다(ws `device.register {code}`, #364 — 묶음 4 에서만). `code` 는 새 기기의
    /// 연결 코드([`register::connection_code`]). 큐에 이미 들어 있는 것이 다 나간 뒤 보내고, 한 번에 하나씩이다.
    ///
    /// # Errors
    /// 다른 사람이 쓰는 아이디 [`Error::HandleTaken`], 관리자 아님·코드 형식·지문 불일치 `Error::Relay("protocol")`,
    /// `timeout` 안에 응답이 없거나 응답 전에 끊기면 [`Error::Unreachable`] — 등록됐을 수도 있다(같은 코드로 다시 부르면 멱등).
    pub async fn device_register(&self, code: &str, timeout: Duration) -> Result<DeviceRegistered> {
        let (tx, rx) = oneshot::channel();
        self.register
            .send((code.to_owned(), tx))
            .map_err(|_| Error::Unreachable)?;
        self.wake.notify_one();
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            _ => Err(Error::Unreachable),
        }
    }

    /// 상대의 `pending` 기기를 사람이 확인했다(`CmdTrustDevice`, #313 결정 b) → `trusted`. 바뀐 피어를 돌려준다.
    /// 그 기기에서 와서 보류 중인 메시지를 풀어 주는 것은 core 몫이다.
    ///
    /// # Errors
    /// 모르는 기기·그 사용자의 기기가 아님 [`Error::UnknownDevice`], `pending` 이 아님 [`Error::NotPending`], sqlite 오류.
    /// '다시 받기'(묶음 22 §9·§12-19 — `CmdConversationRejoin`): 그 대화의 그룹에 최신 GroupInfo 로 다시 들어간다(external
    /// commit). 그동안 대화는 `syncing`, 들어가면 `ok`(멈춘 동안 버린 글이 있으면 `lost_since`). `conversation` = 상대 사람 주소
    /// (pair)·내 주소(self)·그룹 주소(`+gid@…`).
    ///
    /// # Errors
    /// MLS 가 없거나 대화 주소 꼴이 아니면 `Message`.
    pub fn rejoin_conversation(&self, conversation: &str) -> Result<()> {
        if self.mls_state.is_none() {
            return Err(Error::Message("MLS 없음".into()));
        }
        let (user, server) = conversation
            .split('/')
            .next()
            .and_then(|a| a.split_once('@'))
            .ok_or_else(|| Error::Message("대화 주소 꼴".into()))?;
        let header = if let Some(gid) = user.strip_prefix('+') {
            gid.to_owned()
        } else {
            let me = self.me.address.split('@').next().unwrap_or_default();
            if server.is_empty() || user.is_empty() {
                return Err(Error::Message("대화 주소 꼴".into()));
            }
            mls_conn::header_of(&mls_conn::conv(me, user).gid)
        };
        if let Ok(mut a) = self.rejoin_asks.lock() {
            a.push(header);
        }
        self.wake.notify_one();
        Ok(())
    }

    pub fn trust_device(&self, user: &str, device_id: &str) -> Result<Peer> {
        let mut p = self
            .store
            .peer(device_id)?
            .filter(|p| p.user == user)
            .ok_or(Error::UnknownDevice)?;
        if p.trust != Trust::Pending {
            return Err(Error::NotPending(p.trust));
        }
        self.store.set_trust(device_id, Trust::Trusted)?;
        self.store.add_basis(device_id, "human")?;
        self.store.set_pending_since(device_id, None)?;
        p.trust = Trust::Trusted;
        // 내 다른 기기를 확인했다 — 그 확인이 곧 서명이다(#393 §7a-1). 동료들은 이 서명으로 그 기기를 믿는다.
        if let Some((me, server)) = self.me.address.split_once('@') {
            if me == user {
                keys::queue_certify(&self.store, &self.keys, server, me, device_id, &p.x25519)?;
                self.wake.notify_one();
            }
        }
        Ok(p)
    }

    /// 아는 상대 기기 전부(사용자·device_id 순) — sync 재발행용.
    ///
    /// # Errors
    /// sqlite 오류.
    pub fn peers(&self) -> Result<Vec<Peer>> {
        self.store.peers()
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// 이 기기의 사람 주소·기기 지문.
    pub fn me(&self) -> &Me {
        &self.me
    }

    /// 연결 루프를 멈추라 하고 끝날 때까지(상한 `wait`) 기다린다. 다른 곳이 이 클라이언트를 쥐고 있어도 연결은 닫힌다 —
    /// 휴대폰이 뒤로 갈 때(모바일 검증 S3). 이 클라이언트는 다시 붙지 않으므로 다시 쓰려면 새로 만든다. 상한 안에 끝났으면 true.
    pub async fn close(&self, wait: std::time::Duration) -> bool {
        let _ = self.shutdown.send(true);
        let mut ended = self.ended.clone();
        let done = tokio::time::timeout(wait, async { ended.wait_for(|e| *e).await.is_ok() }).await;
        // 보낸 쪽이 사라졌어도(루프가 panic 으로 끝남) 끝난 것이다.
        done.is_ok()
    }

    /// #870 맥이 잠든다(`NSWorkspaceWillSleepNotification`) — 붙은 연결을 닫는 이유 `sleep` 으로 닫고, [`Self::wake`] 까지
    /// (깸 알림을 놓쳐도 깨어 있는 시간 [`conn::ASLEEP_MAX`] 뒤엔 저절로) 다시 붙지 않는다. 닫는 프레임이 나가 연결이 없어질
    /// 때까지(상한 `wait`) 기다린다 — 잠들기 알림을 받은 스레드가 돌아가면 곧 잔다. 상한 안에 받아들였으면 true. 큐는 그대로
    /// 두었다가 깬 뒤 이어서 보낸다.
    pub async fn sleep(&self, wait: std::time::Duration) -> bool {
        let mut slept = self.away.slept.subscribe();
        self.away.asleep.send_replace(true);
        let mut ended = self.ended.clone();
        tokio::time::timeout(wait, async {
            tokio::select! {
                r = async { slept.wait_for(|s| *s).await.is_ok() } => r,
                // 루프가 이미 끝났으면 연결도 없다.
                _ = async { ended.wait_for(|e| *e).await.is_ok() } => true,
            }
        })
        .await
        .unwrap_or(false)
    }

    /// #870 맥이 깼다(`NSWorkspaceDidWakeNotification`) — 바로 다시 붙는다. 잠들지 않았으면 아무 일 없음.
    pub fn wake(&self) {
        self.away.asleep.send_replace(false);
    }

    /// #870 앱 종료 — 닫는 이유 `quit` 를 실어 닫고 연결 루프가 끝날 때까지(상한 `wait`) 기다린다. relay 는 디렉터리 내 기기
    /// 항목에 '꺼짐'으로 적는다(이유 없이 끊기면 lost). 상한 안에 끝났으면 true.
    pub async fn quit(&self, wait: std::time::Duration) -> bool {
        self.away
            .quit
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.close(wait).await
    }

    /// 휴대폰이 뒤로 감 — 닫는 이유 `sleep` 을 실어 닫고 연결 루프가 끝날 때까지(상한 `wait`) 기다린다. 동료 쪽엔 맥 잠듦과 같은
    /// '자리 비움'(이유 없이 닫으면 lost). [`Self::close`] 와 같이 이 클라이언트는 다시 붙지 않는다. 상한 안에 끝났으면 true.
    pub async fn close_background(&self, wait: std::time::Duration) -> bool {
        self.away
            .background
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.close(wait).await
    }

    /// 연결 루프를 멈추고 끝날 때까지 기다린다.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

impl Drop for RelayClient {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

/// `server.status` 의 답 → 결과. 승인 전 기기의 거절(ref 없는 `device_unconfirmed`, #909)은 관리자 아님과 가른다 — 화면이
/// '이 기기 승인 필요'를 보이게.
fn server_status_answer(
    answer: conn::ControlAnswer,
) -> Result<lodelai_protocol::generated::ws::ServerStatus> {
    match answer {
        conn::ControlAnswer::Status(v) => {
            serde_json::from_value(*v).map_err(|e| Error::Relay(format!("server.status 형식: {e}")))
        }
        conn::ControlAnswer::DeviceUnconfirmed => Err(Error::DeviceUnconfirmed),
        _ => Err(Error::Refused),
    }
}

#[cfg(test)]
mod server_status_answer_tests {
    use super::{conn::ControlAnswer, server_status_answer, Error};

    /// #909: 승인 전 기기의 거절은 Refused 로 뭉개지 않는다.
    #[test]
    fn 승인_전_기기_거절은_device_unconfirmed_로_넘긴다() {
        assert!(matches!(
            server_status_answer(ControlAnswer::DeviceUnconfirmed),
            Err(Error::DeviceUnconfirmed)
        ));
        assert!(matches!(
            server_status_answer(ControlAnswer::Refused),
            Err(Error::Refused)
        ));
    }
}
