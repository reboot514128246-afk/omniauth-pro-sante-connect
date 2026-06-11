# [CRITICAL] Authentication Bypass / Account Takeover via UID Collision

## Vulnerable Code
`lib/omniauth/strategies/pro_sante_connect.rb:7` — `OmniAuth::Strategies::ProSanteConnect`

## Root Cause
The `OmniAuth::Strategies::ProSanteConnect` strategy failed to implement the `uid` method or block. In OmniAuth, if a strategy does not define a `uid`, it defaults to `nil`.

Every successful authentication resulted in a `nil` UID. Applications using this gem typically rely on the `uid` to uniquely identify and sign in users. If multiple users are assigned the same `nil` UID, the application will treat them as the same account, leading to account takeover.

## Attack Path
1. Attacker authenticates via PRO Santé Connect using their own credentials.
2. The strategy completes the OAuth2 flow but returns `uid: nil`.
3. The application signs the attacker into the account associated with `uid: nil`.
4. If another user (victim) had previously signed in, their account is also associated with `uid: nil`.
5. The attacker is now logged in as the victim.

## PoC
```bash
./run_poc.sh
# Expected output (when fixed):
# UID for User A: "user_A-team_A"
# UID for User B: "user_B-team_B"
# 1 runs, 1 assertions, 0 failures, 0 errors, 0 skips

# Expected output (if vulnerable):
# UID for User A: nil
# UID for User B: nil
# 1 runs, 1 assertions, 1 failures, 0 errors, 0 skips
```

## Impact
Critical. Total authentication bypass and account takeover for any application using this gem.

## Fix
Implement the `uid` block to provide a unique identifier (concatenating user ID and team ID) and implement the `identity` method to fetch user information from the `/userinfo` endpoint.

## Status
CONFIRMED
