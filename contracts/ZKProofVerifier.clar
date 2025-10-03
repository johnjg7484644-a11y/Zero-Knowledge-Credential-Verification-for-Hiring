(define-constant ERR-NOT-AUTHORIZED u100)
(define-constant ERR-INVALID-PROOF u101)
(define-constant ERR-INVALID-SCHEMA u102)
(define-constant ERR-INVALID-COMMITMENT u103)
(define-constant ERR-INVALID-VERIFIER-KEY u104)
(define-constant ERR-INVALID-ATTRIBUTE u105)
(define-constant ERR-PROOF-ALREADY-EXISTS u106)
(define-constant ERR-PROOF-NOT-FOUND u107)
(define-constant ERR-INVALID-TIMESTAMP u108)
(define-constant ERR-AUTHORITY-NOT-VERIFIED u109)
(define-constant ERR-INVALID-THRESHOLD u110)
(define-constant ERR-INVALID-RANGE u111)
(define-constant ERR-UPDATE-NOT-ALLOWED u112)
(define-constant ERR-INVALID-UPDATE-PARAM u113)
(define-constant ERR-MAX-SCHEMAS-EXCEEDED u114)
(define-constant ERR-INVALID-PROOF-TYPE u115)
(define-constant ERR-INVALID-PUBLIC-INPUT u116)
(define-constant ERR-INVALID-PROOF_LENGTH u117)
(define-constant ERR-INVALID_SIGNAL u118)
(define-constant ERR-INVALID_HASH u119)
(define-constant ERR-INVALID_STATUS u120)
(define-constant ERR-INVALID_EXPIRY u121)
(define-constant ERR-INVALID_ISSUER u122)
(define-constant ERR-INVALID_RECIPIENT u123)
(define-constant ERR-INVALID_SIGNATURE u124)
(define-constant ERR-INVALID_NONCE u125)

(define-data-var next-schema-id uint u0)
(define-data-var max-schemas uint u500)
(define-data-var verification-fee uint u500)
(define-data-var authority-contract (optional principal) none)

(define-map schemas
  uint
  {
    name: (string-utf8 100),
    proof-type: (string-utf8 50),
    verifier-key: (buff 128),
    attribute-count: uint,
    min-threshold: uint,
    max-range: uint,
    timestamp: uint,
    creator: principal,
    status: bool,
    expiry: uint,
    issuer: principal,
    public-input-schema: (buff 64),
    signal-hash: (buff 32)
  }
)

(define-map schemas-by-name
  (string-utf8 100)
  uint)

(define-map proofs
  uint
  {
    schema-id: uint,
    commitment: (buff 32),
    proof-data: (buff 256),
    public-input: (buff 64),
    timestamp: uint,
    verifier: principal,
    status: bool,
    nonce: uint
  }
)

(define-map proof-updates
  uint
  {
    update-commitment: (buff 32),
    update-proof-data: (buff 256),
    update-timestamp: uint,
    updater: principal
  }
)

(define-read-only (get-schema (id uint))
  (map-get? schemas id)
)

(define-read-only (get-proof (id uint))
  (map-get? proofs id)
)

(define-read-only (get-proof-updates (id uint))
  (map-get? proof-updates id)
)

(define-read-only (is-schema-registered (name (string-utf8 100)))
  (is-some (map-get? schemas-by-name name))
)

(define-private (validate-name (name (string-utf8 100)))
  (if (and (> (len name) u0) (<= (len name) u100))
      (ok true)
      (err ERR-INVALID-UPDATE-PARAM))
)

(define-private (validate-proof-type (ptype (string-utf8 50)))
  (if (or (is-eq ptype "groth16") (is-eq ptype "plonk") (is-eq ptype "pedersen"))
      (ok true)
      (err ERR-INVALID-PROOF-TYPE))
)

(define-private (validate-verifier-key (key (buff 128)))
  (if (is-eq (len key) u128)
      (ok true)
      (err ERR-INVALID_VERIFIER-KEY))
)

(define-private (validate-attribute-count (count uint))
  (if (and (> count u0) (<= count u20))
      (ok true)
      (err ERR-INVALID_ATTRIBUTE))
)

(define-private (validate-min-threshold (threshold uint))
  (if (> threshold u0)
      (ok true)
      (err ERR-INVALID-THRESHOLD))
)

(define-private (validate-max-range (range uint))
  (if (> range u0)
      (ok true)
      (err ERR-INVALID-RANGE))
)

(define-private (validate-timestamp (ts uint))
  (if (>= ts block-height)
      (ok true)
      (err ERR-INVALID-TIMESTAMP))
)

(define-private (validate-expiry (exp uint))
  (if (> exp block-height)
      (ok true)
      (err ERR-INVALID_EXPIRY))
)

(define-private (validate-issuer (iss principal))
  (if (not (is-eq iss tx-sender))
      (ok true)
      (err ERR-INVALID_ISSUER))
)

(define-private (validate-public-input (input (buff 64)))
  (if (is-eq (len input) u64)
      (ok true)
      (err ERR-INVALID_PUBLIC_INPUT))
)

(define-private (validate-signal-hash (hash (buff 32)))
  (if (is-eq (len hash) u32)
      (ok true)
      (err ERR-INVALID_HASH))
)

(define-private (validate-commitment (comm (buff 32)))
  (if (is-eq (len comm) u32)
      (ok true)
      (err ERR-INVALID-COMMITMENT))
)

(define-private (validate-proof-data (data (buff 256)))
  (if (and (>= (len data) u128) (<= (len data) u256))
      (ok true)
      (err ERR-INVALID_PROOF_LENGTH))
)

(define-private (validate-nonce (nonce uint))
  (if (> nonce u0)
      (ok true)
      (err ERR-INVALID_NONCE))
)

(define-private (validate-principal (p principal))
  (if (not (is-eq p 'SP000000000000000000002Q6VF78))
      (ok true)
      (err ERR-NOT-AUTHORIZED))
)

(define-private (mock-verify (proof (buff 256)) (key (buff 128)) (input (buff 64)))
  (ok true)
)

(define-public (set-authority-contract (contract-principal principal))
  (begin
    (try! (validate-principal contract-principal))
    (asserts! (is-none (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set authority-contract (some contract-principal))
    (ok true)
  )
)

(define-public (set-max-schemas (new-max uint))
  (begin
    (asserts! (> new-max u0) (err ERR-MAX-SCHEMAS-EXCEEDED))
    (asserts! (is-some (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set max-schemas new-max)
    (ok true)
  )
)

(define-public (set-verification-fee (new-fee uint))
  (begin
    (asserts! (>= new-fee u0) (err ERR-INVALID-UPDATE-PARAM))
    (asserts! (is-some (var-get authority-contract)) (err ERR-AUTHORITY-NOT-VERIFIED))
    (var-set verification-fee new-fee)
    (ok true)
  )
)

(define-public (register-schema
  (schema-name (string-utf8 100))
  (proof-type (string-utf8 50))
  (verifier-key (buff 128))
  (attribute-count uint)
  (min-threshold uint)
  (max-range uint)
  (expiry uint)
  (public-input-schema (buff 64))
  (signal-hash (buff 32))
)
  (let (
        (next-id (var-get next-schema-id))
        (current-max (var-get max-schemas))
        (authority (var-get authority-contract))
      )
    (asserts! (< next-id current-max) (err ERR-MAX-SCHEMAS-EXCEEDED))
    (try! (validate-name schema-name))
    (try! (validate-proof-type proof-type))
    (try! (validate-verifier-key verifier-key))
    (try! (validate-attribute-count attribute-count))
    (try! (validate-min-threshold min-threshold))
    (try! (validate-max-range max-range))
    (try! (validate-expiry expiry))
    (try! (validate-public-input public-input-schema))
    (try! (validate-signal-hash signal-hash))
    (asserts! (is-none (map-get? schemas-by-name schema-name)) (err ERR-PROOF-ALREADY-EXISTS))
    (let ((authority-recipient (unwrap! authority (err ERR-AUTHORITY-NOT-VERIFIED))))
      (try! (stx-transfer? (var-get verification-fee) tx-sender authority-recipient))
    )
    (map-set schemas next-id
      {
        name: schema-name,
        proof-type: proof-type,
        verifier-key: verifier-key,
        attribute-count: attribute-count,
        min-threshold: min-threshold,
        max-range: max-range,
        timestamp: block-height,
        creator: tx-sender,
        status: true,
        expiry: expiry,
        issuer: tx-sender,
        public-input-schema: public-input-schema,
        signal-hash: signal-hash
      }
    )
    (map-set schemas-by-name schema-name next-id)
    (var-set next-schema-id (+ next-id u1))
    (print { event: "schema-registered", id: next-id })
    (ok next-id)
  )
)

(define-public (submit-proof
  (schema-id uint)
  (commitment (buff 32))
  (proof-data (buff 256))
  (public-input (buff 64))
  (nonce uint)
)
  (let (
        (schema (map-get? schemas schema-id))
        (proof-id (var-get next-schema-id))
      )
    (match schema
      s
        (begin
          (try! (validate-commitment commitment))
          (try! (validate-proof-data proof-data))
          (try! (validate-public-input public-input))
          (try! (validate-nonce nonce))
          (asserts! (is-eq (get status s) true) (err ERR-INVALID_STATUS))
          (asserts! (< block-height (get expiry s)) (err ERR-INVALID_EXPIRY))
          (try! (mock-verify proof-data (get verifier-key s) public-input))
          (map-set proofs proof-id
            {
              schema-id: schema-id,
              commitment: commitment,
              proof-data: proof-data,
              public-input: public-input,
              timestamp: block-height,
              verifier: tx-sender,
              status: true,
              nonce: nonce
            }
          )
          (print { event: "proof-submitted", id: proof-id })
          (ok proof-id)
        )
      (err ERR-INVALID-SCHEMA)
    )
  )
)

(define-public (verify-proof (proof-id uint))
  (let ((proof (map-get? proofs proof-id)))
    (match proof
      p
        (let ((schema (map-get? schemas (get schema-id p))))
          (match schema
            s
              (begin
                (asserts! (is-eq (get status p) true) (err ERR-INVALID_STATUS))
                (try! (mock-verify (get proof-data p) (get verifier-key s) (get public-input p)))
                (ok true)
              )
            (err ERR-INVALID_SCHEMA)
          )
        )
      (err ERR-PROOF-NOT-FOUND)
    )
  )
)

(define-public (update-schema
  (schema-id uint)
  (update-name (string-utf8 100))
  (update-min-threshold uint)
  (update-max-range uint)
)
  (let ((schema (map-get? schemas schema-id)))
    (match schema
      s
        (begin
          (asserts! (is-eq (get creator s) tx-sender) (err ERR-NOT-AUTHORIZED))
          (try! (validate-name update-name))
          (try! (validate-min-threshold update-min-threshold))
          (try! (validate-max-range update-max-range))
          (let ((existing (map-get? schemas-by-name update-name)))
            (match existing
              existing-id
                (asserts! (is-eq existing-id schema-id) (err ERR-PROOF-ALREADY-EXISTS))
              (begin true)
            )
          )
          (let ((old-name (get name s)))
            (if (is-eq old-name update-name)
                (ok true)
                (begin
                  (map-delete schemas-by-name old-name)
                  (map-set schemas-by-name update-name schema-id)
                  (ok true)
                )
            )
          )
          (map-set schemas schema-id
            (merge s {
              name: update-name,
              min-threshold: update-min-threshold,
              max-range: update-max-range,
              timestamp: block-height
            })
          )
          (print { event: "schema-updated", id: schema-id })
          (ok true)
        )
      (err ERR-INVALID_SCHEMA)
    )
  )
)

(define-public (get-schema-count)
  (ok (var-get next-schema-id))
)

(define-public (check-schema-existence (name (string-utf8 100)))
  (ok (is-schema-registered name))
)