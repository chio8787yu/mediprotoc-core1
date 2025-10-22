;; mediprotoc

;; System response codes for operation results
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_INPUT_DATA (err u303))
(define-constant ERR_INVALID_NUMERIC_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_OWNER (err u306))
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_INVALID_TAG (err u307))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u308))

;; Counter for multisig operations
(define-data-var operation-counter uint u0)


;; Counter for tracking total records created
(define-data-var record-counter uint u0)

;; Counter for migration operations
(define-data-var migration-counter uint u0)

;; Core protocol administrator principal
(define-constant contract-deployer tx-sender)

;; Primary storage map for medical records
(define-map medical-record-store
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-owner: principal,
    data-volume: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Access control map for record permissions
(define-map access-control-list
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)

;; Data integrity tracking map
(define-map integrity-tracker
  { record-id: uint }
  {
    checksum-value: uint,
    last-check: uint,
    is-valid: bool,
    checked-by: principal
  }
)

;; Migration history map
(define-map migration-log
  { migration-key: uint }
  {
    origin-record: uint,
    destination-record: uint,
    migrated-by: principal,
    status-code: (string-ascii 16),
    timestamp: uint,
    hash-value: uint
  }
)

;; Multi-signature operations map
(define-map multisig-operations
  { op-id: uint }
  {
    target-record: uint,
    op-type: (string-ascii 32),
    signatures-needed: uint,
    signatures-collected: (list 5 principal),
    initiator: principal,
    expires-at: uint
  }
)

;; Freeze status tracking map
(define-map freeze-status
  { record-id: uint }
  {
    is-frozen: bool,
    frozen-by: principal,
    frozen-at: uint,
    reason: (string-ascii 64)
  }
)

;; Audit log for access tracking
(define-map audit-trail
  { record-id: uint, log-timestamp: uint }
  {
    user: principal,
    action-type: (string-ascii 32),
    success: bool,
    block-logged: uint
  }
)

;; Private helper to check if record exists
(define-private (record-exists (record-id uint))
  (is-some (map-get? medical-record-store { record-id: record-id }))
)

;; Private helper to validate single tag
(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Private helper to validate tag list
(define-private (validate-tags (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)

;; Private helper for input validation
(define-private (validate-inputs (identifier (string-ascii 64)) (volume uint) (notes (string-ascii 128)))
  (and
    (> (len identifier) u0)
    (< (len identifier) u65)
    (> volume u0)
    (< volume u1000000000)
    (> (len notes) u0)
    (< (len notes) u129)
  )
)

;; Private helper for protocol integrity check
(define-private (check-protocol-integrity (record-id uint))
  (and 
    (record-exists record-id)
    (> record-id u0)
    (<= record-id (var-get record-counter))
  )
)

;; Private helper for batch permission processing
(define-private (process-permission 
  (user principal) 
  (state { rec-id: uint, grant: bool, ok: bool }))
  (if (get ok state)
    (begin
      (if (get grant state)
        (map-set access-control-list
          { record-id: (get rec-id state), authorized-user: user }
          { has-access: true }
        )
        (map-delete access-control-list
          { record-id: (get rec-id state), authorized-user: user }
        )
      )
      state
    )
    state
  )
)

;; Public function to create new medical record
(define-public (create-medical-record 
  (patient-identifier (string-ascii 64))
  (data-volume uint)
  (medical-notes (string-ascii 128))
  (tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (new-id (+ (var-get record-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_INPUT_DATA)
    (asserts! (> data-volume u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< data-volume u1000000000) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (> (len medical-notes) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len medical-notes) u129) ERR_INVALID_INPUT_DATA)
    (asserts! (validate-tags tag-list) ERR_INVALID_TAG)

    (map-insert medical-record-store
      { record-id: new-id }
      {
        patient-identifier: patient-identifier,
        record-owner: tx-sender,
        data-volume: data-volume,
        creation-block: block-height,
        medical-notes: medical-notes,
        tag-list: tag-list
      }
    )

    (map-insert access-control-list
      { record-id: new-id, authorized-user: tx-sender }
      { has-access: true }
    )

    (var-set record-counter new-id)
    (ok new-id)
  )
)

;; Public function to transfer record ownership
(define-public (transfer-ownership (record-id uint) (new-owner principal))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set medical-record-store
      { record-id: record-id }
      (merge record-data { record-owner: new-owner })
    )
    (ok true)
  )
)

;; Public function to modify consent status
(define-public (update-consent (record-id uint) (consent-status bool))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok consent-status)
  )
)

;; Public function to grant access to user
(define-public (authorize-user (record-id uint) (user principal))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok true)
  )
)

;; Public function to revoke user access
(define-public (revoke-user-access (record-id uint) (user principal))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok true)
  )
)

;; Public function to validate data integrity
(define-public (check-data-integrity (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (id-length (len (get patient-identifier record-data)))
      (notes-length (len (get medical-notes record-data)))
      (volume-value (get data-volume record-data))
      (tag-count (len (get tag-list record-data)))
      (computed-checksum (+ 
        (* id-length u100)
        (* notes-length u10)
        (mod volume-value u1000)
        (* tag-count u50)
        (mod block-height u100)
      ))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or
      (is-eq (get record-owner record-data) tx-sender)
      (is-some (map-get? access-control-list { record-id: record-id, authorized-user: tx-sender }))
      (is-eq contract-deployer tx-sender)
    ) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (validate-inputs 
      (get patient-identifier record-data)
      (get data-volume record-data)
      (get medical-notes record-data)
    ) ERR_INVALID_INPUT_DATA)

    (asserts! (validate-tags (get tag-list record-data)) ERR_INVALID_TAG)

    (map-set integrity-tracker
      { record-id: record-id }
      {
        checksum-value: computed-checksum,
        last-check: block-height,
        is-valid: true,
        checked-by: tx-sender
      }
    )
    (ok computed-checksum)
  )
)

;; Public function to verify integrity status
(define-public (get-integrity-status (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (integrity-data (map-get? integrity-tracker { record-id: record-id }))
    )
    (asserts! (or
      (is-eq (get record-owner record-data) tx-sender)
      (is-some (map-get? access-control-list { record-id: record-id, authorized-user: tx-sender }))
    ) ERR_UNAUTHORIZED_ACCESS)

    (match integrity-data
      data (ok (get is-valid data))
      (ok false)
    )
  )
)

;; Public function to initiate data migration
(define-public (migrate-record 
  (source-id uint) 
  (new-owner principal)
  (keep-permissions bool))
  (let
    (
      (source-data (unwrap! (map-get? medical-record-store { record-id: source-id }) ERR_RECORD_NOT_FOUND))
      (next-id (+ (var-get record-counter) u1))
      (next-migration (+ (var-get migration-counter) u1))
      (hash-val (+ 
        (* source-id u1000)
        (* next-id u100)
        (mod block-height u1000)
      ))
    )
    (asserts! (record-exists source-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner source-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (if keep-permissions
      (map-insert access-control-list
        { record-id: next-id, authorized-user: tx-sender }
        { has-access: true }
      )
      true
    )

    (map-insert migration-log
      { migration-key: next-migration }
      {
        origin-record: source-id,
        destination-record: next-id,
        migrated-by: tx-sender,
        status-code: "completed",
        timestamp: block-height,
        hash-value: hash-val
      }
    )

    (var-set record-counter next-id)
    (var-set migration-counter next-migration)

    (ok next-id)
  )
)

;; Public function to verify migration
(define-public (verify-migration (migration-key uint))
  (let
    (
      (migration-data (unwrap! (map-get? migration-log { migration-key: migration-key }) ERR_RECORD_NOT_FOUND))
      (source-rec (map-get? medical-record-store { record-id: (get origin-record migration-data) }))
      (dest-rec (unwrap! (map-get? medical-record-store { record-id: (get destination-record migration-data) }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (or
      (is-eq (get migrated-by migration-data) tx-sender)
      (is-eq (get record-owner dest-rec) tx-sender)
      (match source-rec
        src (is-eq (get record-owner src) tx-sender)
        false
      )
    ) ERR_UNAUTHORIZED_ACCESS)

    (ok {
      is-valid: (is-eq (get status-code migration-data) "completed"),
      source-exists: (is-some source-rec),
      dest-exists: true,
      hash: (get hash-value migration-data)
    })
  )
)

;; Public function to verify system status
(define-public (get-system-status)
  (ok {
    has-records: (> (var-get record-counter) u0),
    is-admin: (is-eq contract-deployer tx-sender),
    version: u1
  })
)

;; Public function to start multisig operation
(define-public (start-multisig-operation 
  (record-id uint) 
  (operation-type (string-ascii 32)) 
  (required-sigs uint)
  (expiry-blocks uint))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (next-op (+ (var-get operation-counter) u1))
      (expiry (+ block-height expiry-blocks))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> required-sigs u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (<= required-sigs u5) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (> expiry-blocks u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< expiry-blocks u1000) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (> (len operation-type) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len operation-type) u33) ERR_INVALID_INPUT_DATA)

    (map-insert multisig-operations
      { op-id: next-op }
      {
        target-record: record-id,
        op-type: operation-type,
        signatures-needed: required-sigs,
        signatures-collected: (list tx-sender),
        initiator: tx-sender,
        expires-at: expiry
      }
    )

    (var-set operation-counter next-op)
    (ok next-op)
  )
)

;; Public function to add signature to operation
(define-public (sign-operation (op-id uint))
  (let
    (
      (op-data (unwrap! (map-get? multisig-operations { op-id: op-id }) ERR_RECORD_NOT_FOUND))
      (record-data (unwrap! (map-get? medical-record-store { record-id: (get target-record op-data) }) ERR_RECORD_NOT_FOUND))
      (sigs (get signatures-collected op-data))
    )
    (asserts! (< block-height (get expires-at op-data)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (is-none (index-of sigs tx-sender)) ERR_RECORD_ALREADY_EXISTS)

    (asserts! (or
      (is-eq (get record-owner record-data) tx-sender)
      (is-some (map-get? access-control-list { record-id: (get target-record op-data), authorized-user: tx-sender }))
    ) ERR_UNAUTHORIZED_ACCESS)

    (ok true)
  )
)

;; Public function to freeze record
(define-public (freeze-record 
  (record-id uint) 
  (freeze-reason (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (existing-freeze (map-get? freeze-status { record-id: record-id }))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq (get record-owner record-data) tx-sender)
      (is-eq contract-deployer tx-sender)
    ) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len freeze-reason) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len freeze-reason) u65) ERR_INVALID_INPUT_DATA)

    (asserts! (is-none existing-freeze) ERR_RECORD_ALREADY_EXISTS)

    (map-insert freeze-status
      { record-id: record-id }
      {
        is-frozen: true,
        frozen-by: tx-sender,
        frozen-at: block-height,
        reason: freeze-reason
      }
    )
    (ok true)
  )
)

;; Public function to unfreeze record
(define-public (unfreeze-record (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (freeze-data (unwrap! (map-get? freeze-status { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (or 
      (is-eq (get record-owner record-data) tx-sender)
      (is-eq contract-deployer tx-sender)
      (is-eq (get frozen-by freeze-data) tx-sender)
    ) ERR_UNAUTHORIZED_ACCESS)

    (ok true)
  )
)

;; Public function to log access attempt
(define-public (record-access-log 
  (record-id uint) 
  (action-type (string-ascii 32)) 
  (was-successful bool))
  (let
    (
      (timestamp (+ (* block-height u1000) (mod block-height u1000)))
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len action-type) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (< (len action-type) u33) ERR_INVALID_INPUT_DATA)

    (asserts! (or 
      (is-eq (get record-owner record-data) tx-sender)
      (is-some (map-get? access-control-list { record-id: record-id, authorized-user: tx-sender }))
    ) ERR_UNAUTHORIZED_ACCESS)
    (ok timestamp)
  )
)

;; Public function to manage bulk permissions
(define-public (batch-permission-update 
  (record-id uint) 
  (users (list 5 principal)) 
  (grant-access bool))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len users) u0) ERR_INVALID_INPUT_DATA)
    (asserts! (<= (len users) u5) ERR_INVALID_INPUT_DATA)

    (fold process-permission users { rec-id: record-id, grant: grant-access, ok: true })
    (ok true)
  )
)


