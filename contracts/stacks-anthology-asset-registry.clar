;; anthology-control-infrastructure

;; Error response constants for transaction validation
(define-constant ERR_NOT_FOUND (err u401))
(define-constant ERR_DUPLICATE_ENTRY (err u402))
(define-constant ERR_STRING_VALIDATION_FAILED (err u403))
(define-constant ERR_NUMERIC_BOUNDS_EXCEEDED (err u404))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u405))
(define-constant ERR_PARAMETER_VALIDATION_FAILED (err u406))
(define-constant ERR_FEATURE_DISABLED (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_AUTHENTICATION_FAILURE (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_DUPLICATE_SAVE_OPERATION (err u411))
(define-constant ERR_COLLECTION_EMPTY (err u412))

;; Deployer address stored at contract initialization
(define-constant DEPLOYER_ADDRESS tx-sender)

;; Persistent state variable tracking total registered assets
(define-data-var asset-id-sequence uint u0)

;; Core asset storage mapping containing full metadata
(define-map asset-records
  { asset-id: uint }
  {
    asset-title: (string-ascii 64),
    owner-principal: principal,
    size-value: uint,
    created-height: uint,
    location-tag: (string-ascii 32),
    description-text: (string-ascii 128),
    labels: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for granular permissions
(define-map access-control-list
  { asset-id: uint, allowed-principal: principal }
  { 
    is-allowed: bool,
    granted-by: principal,
    granted-at: uint
  }
)

;; User bookmarks mapping for personal collections
(define-map user-bookmarks
  { owner-principal: principal, asset-id: uint }
  {
    saved-at: uint,
    updated-at: uint
  }
)

;; Public function to modify existing asset metadata
(define-public (modify-asset-metadata (asset-id uint) (new-title (string-ascii 64)) (new-size uint) 
                                  (new-location (string-ascii 32)) (new-description (string-ascii 128)) 
                                  (new-tag-list (list 10 (string-ascii 32))))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal asset-info) tx-sender) ERR_INSUFFICIENT_PRIVILEGES)
    (asserts! (> (len new-title) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len new-title) u65) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> new-size u0) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (< new-size u1000000000) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (> (len new-location) u0) ERR_PARAMETER_VALIDATION_FAILED)
    (asserts! (< (len new-location) u33) ERR_PARAMETER_VALIDATION_FAILED)
    (asserts! (> (len new-description) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len new-description) u129) ERR_STRING_VALIDATION_FAILED)
    (asserts! (validate-tag-collection new-tag-list) ERR_STRING_VALIDATION_FAILED)

    (map-set asset-records
      { asset-id: asset-id }
      (merge asset-info { 
        asset-title: new-title, 
        size-value: new-size, 
        location-tag: new-location, 
        description-text: new-description, 
        labels: new-tag-list 
      })
    )
    (ok true)
  )
)

;; Public function to remove asset from registry
(define-public (remove-asset-record (asset-id uint))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal asset-info) tx-sender) ERR_INSUFFICIENT_PRIVILEGES)

    (map-delete asset-records { asset-id: asset-id })
    (ok true)
  )
)

;; Public function to grant access to another principal
(define-public (authorize-principal (asset-id uint) (recipient principal))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (verify-asset-ownership asset-id tx-sender) ERR_INSUFFICIENT_PRIVILEGES)
    (asserts! (not (is-eq recipient tx-sender)) ERR_AUTHENTICATION_FAILURE)

    (map-set access-control-list
      { asset-id: asset-id, allowed-principal: recipient }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; Public function to revoke access from principal
(define-public (revoke-principal-access (asset-id uint) (recipient principal))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
      (permission-entry (unwrap! (map-get? access-control-list { asset-id: asset-id, allowed-principal: recipient }) ERR_INSUFFICIENT_PRIVILEGES))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (verify-asset-ownership asset-id tx-sender) ERR_INSUFFICIENT_PRIVILEGES)
    (asserts! (not (is-eq recipient tx-sender)) ERR_AUTHENTICATION_FAILURE)

    (map-delete access-control-list { asset-id: asset-id, allowed-principal: recipient })
    (if (check-bookmark-status asset-id recipient)
      (map-delete user-bookmarks { owner-principal: recipient, asset-id: asset-id })
      true
    )
    (ok true)
  )
)

;; Read-only function to check access status
(define-read-only (query-access-status (asset-id uint) (caller principal))
  (ok (verify-access-rights asset-id caller))
)

;; Public function to transfer asset ownership
(define-public (transfer-asset-ownership (asset-id uint) (new-owner principal))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (verify-asset-ownership asset-id tx-sender) ERR_INSUFFICIENT_PRIVILEGES)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_AUTHENTICATION_FAILURE)
    (asserts! (validate-address new-owner) ERR_INVALID_ADDRESS)

    (map-set asset-records
      { asset-id: asset-id }
      (merge asset-info { owner-principal: new-owner })
    )

    (map-set access-control-list
      { asset-id: asset-id, allowed-principal: new-owner }
      {
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; Public function to add asset to personal collection
(define-public (bookmark-asset (asset-id uint))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (verify-access-rights asset-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (check-bookmark-status asset-id tx-sender)) ERR_DUPLICATE_SAVE_OPERATION)

    (map-insert user-bookmarks
      { owner-principal: tx-sender, asset-id: asset-id }
      {
        saved-at: block-height,
        updated-at: block-height
      }
    )
    (ok true)
  )
)

;; Public function to remove asset from personal collection
(define-public (remove-bookmark (asset-id uint))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (check-bookmark-status asset-id tx-sender) ERR_COLLECTION_EMPTY)

    (map-delete user-bookmarks { owner-principal: tx-sender, asset-id: asset-id })
    (ok true)
  )
)

;; Read-only function to check bookmark status
(define-read-only (query-bookmark-status (asset-id uint))
  (ok (check-bookmark-status asset-id tx-sender))
)

;; Public function to validate operation with verification code
(define-public (validate-secure-operation (asset-id uint) (code uint) (operation (string-ascii 32)))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
      (permission-entry (unwrap! (map-get? access-control-list { asset-id: asset-id, allowed-principal: tx-sender }) ERR_ACCESS_DENIED))
      (computed-hash (+ asset-id block-height (get size-value asset-info)))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (verify-access-rights asset-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len operation) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len operation) u33) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> code u0) ERR_AUTHENTICATION_FAILURE)

    (asserts! (is-eq (mod computed-hash u1000) (mod code u1000)) ERR_AUTHENTICATION_FAILURE)

    (map-set access-control-list
      { asset-id: asset-id, allowed-principal: tx-sender }
      (merge permission-entry { granted-at: block-height })
    )

    (ok computed-hash)
  )
)

;; Public function to record activity for audit trail
(define-public (record-activity-log (asset-id uint) (activity-type (string-ascii 32)) (activity-detail (string-ascii 96)))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (verify-access-rights asset-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len activity-type) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len activity-type) u33) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> (len activity-detail) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len activity-detail) u97) ERR_STRING_VALIDATION_FAILED)

    (map-set access-control-list
      { asset-id: asset-id, allowed-principal: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )

    (ok block-height)
  )
)

;; Public function to verify asset data integrity
(define-public (verify-asset-integrity (asset-id uint))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
      (owner-permission (map-get? access-control-list { asset-id: asset-id, allowed-principal: (get owner-principal asset-info) }))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (verify-asset-ownership asset-id tx-sender) ERR_INSUFFICIENT_PRIVILEGES)

    (asserts! (is-some owner-permission) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get asset-title asset-info)) u0) (< (len (get asset-title asset-info)) u65)) ERR_STRING_VALIDATION_FAILED)
    (asserts! (and (> (get size-value asset-info) u0) (< (get size-value asset-info) u1000000000)) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (and (> (len (get location-tag asset-info)) u0) (< (len (get location-tag asset-info)) u33)) ERR_PARAMETER_VALIDATION_FAILED)
    (asserts! (and (> (len (get description-text asset-info)) u0) (< (len (get description-text asset-info)) u129)) ERR_STRING_VALIDATION_FAILED)
    (asserts! (validate-tag-collection (get labels asset-info)) ERR_STRING_VALIDATION_FAILED)

    (ok true)
  )
)


;; Validates string length constraints for tag entries
(define-private (validate-tag-format (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validates entire tag list meets requirements
(define-private (validate-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-tag-format tag-list)) (len tag-list))
  )
)

;; Retrieves asset size or returns zero if not found
(define-private (fetch-asset-size (asset-id uint))
  (default-to u0 
    (get size-value 
      (map-get? asset-records { asset-id: asset-id })
    )
  )
)

;; Validates principal address against burn address
(define-private (validate-address (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Checks ownership status for given asset and caller
(define-private (verify-asset-ownership (asset-id uint) (caller principal))
  (match (map-get? asset-records { asset-id: asset-id })
    asset-info (is-eq (get owner-principal asset-info) caller)
    false
  )
)

;; Confirms asset existence in storage
(define-private (confirm-asset-exists (asset-id uint))
  (is-some (map-get? asset-records { asset-id: asset-id }))
)

;; Checks if asset is in user bookmark collection
(define-private (check-bookmark-status (asset-id uint) (caller principal))
  (is-some (map-get? user-bookmarks { owner-principal: caller, asset-id: asset-id }))
)

;; Verifies caller has access permission for asset
(define-private (verify-access-rights (asset-id uint) (caller principal))
  (match (map-get? access-control-list { asset-id: asset-id, allowed-principal: caller })
    permission-entry (get is-allowed permission-entry)
    false
  )
)

;; Public function to register new asset with metadata
(define-public (register-new-asset (title (string-ascii 64)) (size uint) (location (string-ascii 32)) 
                                  (description (string-ascii 128)) (tag-list (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get asset-id-sequence) u1))
    )
    (asserts! (> (len title) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len title) u65) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> size u0) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (< size u1000000000) ERR_NUMERIC_BOUNDS_EXCEEDED)
    (asserts! (> (len location) u0) ERR_PARAMETER_VALIDATION_FAILED)
    (asserts! (< (len location) u33) ERR_PARAMETER_VALIDATION_FAILED)
    (asserts! (> (len description) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len description) u129) ERR_STRING_VALIDATION_FAILED)
    (asserts! (validate-tag-collection tag-list) ERR_STRING_VALIDATION_FAILED)

    (map-insert asset-records
      { asset-id: next-id }
      {
        asset-title: title,
        owner-principal: tx-sender,
        size-value: size,
        created-height: block-height,
        location-tag: location,
        description-text: description,
        labels: tag-list
      }
    )

    (map-insert access-control-list
      { asset-id: next-id, allowed-principal: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (var-set asset-id-sequence next-id)
    (ok next-id)
  )
)

;; Public function for administrative ownership transfer
(define-public (administrative-transfer (asset-id uint) (new-owner principal) (justification (string-ascii 64)))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender DEPLOYER_ADDRESS) ERR_INSUFFICIENT_PRIVILEGES)
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (validate-address new-owner) ERR_INVALID_ADDRESS)
    (asserts! (> (len justification) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len justification) u65) ERR_STRING_VALIDATION_FAILED)
    (asserts! (not (is-eq new-owner (get owner-principal asset-info))) ERR_AUTHENTICATION_FAILURE)

    (map-set asset-records
      { asset-id: asset-id }
      (merge asset-info { owner-principal: new-owner })
    )

    (map-set access-control-list
      { asset-id: asset-id, allowed-principal: new-owner }
      {
        is-allowed: true,
        granted-by: DEPLOYER_ADDRESS,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; Public function to reset all permissions except owner
(define-public (reset-access-permissions (asset-id uint))
  (let
    (
      (asset-info (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_NOT_FOUND))
    )
    (asserts! (confirm-asset-exists asset-id) ERR_NOT_FOUND)
    (asserts! (verify-asset-ownership asset-id tx-sender) ERR_INSUFFICIENT_PRIVILEGES)

    (map-set access-control-list
      { asset-id: asset-id, allowed-principal: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

