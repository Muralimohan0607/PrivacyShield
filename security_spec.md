# PrivacyShield Firestore Security Specification

## 1. Data Invariants
1. **Strict Ownership & PII Isolation**: `users/{userId}` contains private email and profile details; only the verified owner (`request.auth.uid == userId && request.auth.token.email_verified == true`) may read, create, update, or delete their document.
2. **Master Gate**: Every subcollection document under `/users/{userId}/inventory/{itemId}`, `/users/{userId}/assessments/{assessmentId}`, and `/users/{userId}/chatHistory/{messageId}` requires the parent `/users/{userId}` document to exist and belong to `request.auth.uid`.
3. **Immutable History & Timestamps**: `ownerId` and `createdAt` are immutable after creation; `createdAt` (on create) and `updatedAt` (on create/update) must strictly equal `request.time`.
4. **Bounded Payloads & Strict Keys**: Every write validates exact required/allowed keys (`hasAll` + `hasOnly`), string `.size()` bounds, array `.size()` bounds + first-element type checks, and path ID regex (`^[a-zA-Z0-9_\-]+$`, max 128 chars).
5. **No Blanket List Reads**: Every `allow list` validates `resource.data.ownerId == request.auth.uid` under the user's own subtree.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated read** of `/users/uidA` or `/users/uidA/assessments/scan1`.
2. **Cross-user PII read** (`uidB` attempting `get` on `/users/uidA`).
3. **Unverified email write** (`email_verified == false` attempting to create `/users/uidA`).
4. **Shadow field injection** on `/users/uidA` create/update (adding `"isAdmin": true` or `"role": "admin"`).
5. **Identity spoofing** on `/users/uidA/inventory/item1` (`ownerId: "uidB"`).
6. **Orphaned subcollection write** to `/users/uidA/inventory/item1` when `/users/uidA` does not exist.
7. **ID poisoning** with 200-char or slash/space document ID `/users/uidA/inventory/bad id!...`.
8. **Client-forged timestamp** (`createdAt` set to a past client date instead of `request.time`).
9. **Immortal field mutation** on `/users/uidA/inventory/item1` update (modifying `createdAt` or `ownerId`).
10. **Unbounded array / value poisoning** (`completedSteps` with 50 entries or non-string element `[123]`).
11. **Oversized string DoS** (`service` > 150 chars or `question` > 1200 chars).
12. **History tampering** (attempting `update` on immutable `/users/uidA/assessments/scan1` or `/users/uidA/chatHistory/msg1`).
