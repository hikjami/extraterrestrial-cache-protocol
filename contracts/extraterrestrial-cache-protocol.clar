;; extraterrestrial-cache-protocol

;; User bookmark tracking
(define-map user-bookmarks
  { user-wallet: principal, bookmarked-entry: uint }
  {
    bookmark-created-block: uint,
    bookmark-updated-block: uint
  }
)

;; Access permission mappings
(define-map access-permissions
  { entry-id: uint, viewer-wallet: principal }
  {
    can-view: bool,
    granted-by: principal,
    granted-at-block: uint
  }
)

;; ========================================
;; ERROR CODE DEFINITIONS
;; ========================================

(define-constant ERR_ENTRY_MISSING (err u401))
(define-constant ERR_DUPLICATE_RECORD (err u402))
(define-constant ERR_INVALID_CATALOG_ID (err u403))
(define-constant ERR_WEIGHT_BOUNDS_VIOLATION (err u404))
(define-constant ERR_UNAUTHORIZED_ACTION (err u405))
(define-constant ERR_INVALID_SOURCE_COORDS (err u406))
(define-constant ERR_FORBIDDEN_OPERATION (err u407))
(define-constant ERR_VIEW_PERMISSION_DENIED (err u408))
(define-constant ERR_INVALID_TOKEN_DATA (err u409))
(define-constant ERR_PRINCIPAL_FORMAT_ERROR (err u410))
(define-constant ERR_BOOKMARK_EXISTS (err u411))
(define-constant ERR_BOOKMARK_NOT_FOUND (err u412))

;; Contract deployer authority
(define-constant CONTRACT_AUTHORITY tx-sender)

;; ========================================
;; DATA STORAGE VARIABLES
;; ========================================

(define-data-var total-catalog-entries uint u0)

;; ========================================
;; PERSISTENT DATA MAPS
;; ========================================

;; Primary catalog storage structure
(define-map catalog-records
  { entry-id: uint }
  {
    catalog-name: (string-ascii 64),
    curator-address: principal,
    mass-grams: uint,
    block-registered: uint,
    source-location: (string-ascii 32),
    description-text: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; ========================================
;; ACCESS CONTROL MANAGEMENT
;; ========================================

(define-public (grant-view-access (entry-id uint) (recipient-wallet principal))
  (let
    (
      (record-check (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-curator-of-entry entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient-wallet tx-sender)) ERR_INVALID_TOKEN_DATA)

    (map-set access-permissions
      { entry-id: entry-id, viewer-wallet: recipient-wallet }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-view-access (entry-id uint) (target-wallet principal))
  (let
    (
      (record-check (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
      (permission-check (unwrap! (map-get? access-permissions { entry-id: entry-id, viewer-wallet: target-wallet }) ERR_UNAUTHORIZED_ACTION))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-curator-of-entry entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq target-wallet tx-sender)) ERR_INVALID_TOKEN_DATA)

    (map-delete access-permissions { entry-id: entry-id, viewer-wallet: target-wallet })

    (if (bookmark-is-active entry-id target-wallet)
      (map-delete user-bookmarks { user-wallet: target-wallet, bookmarked-entry: entry-id })
      true
    )
    (ok true)
  )
)

(define-read-only (check-access-permission (entry-id uint) (wallet-address principal))
  (ok (has-view-permission entry-id wallet-address))
)

;; ========================================
;; OWNERSHIP TRANSFER FUNCTIONS
;; ========================================

(define-public (transfer-curator-role (entry-id uint) (new-curator principal))
  (let
    (
      (existing-record (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-curator-of-entry entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-curator tx-sender)) ERR_INVALID_TOKEN_DATA)
    (asserts! (validate-principal-address new-curator) ERR_PRINCIPAL_FORMAT_ERROR)

    (map-set catalog-records
      { entry-id: entry-id }
      (merge existing-record { curator-address: new-curator })
    )

    (map-set access-permissions
      { entry-id: entry-id, viewer-wallet: new-curator }
      {
        can-view: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; SECURITY VERIFICATION OPERATIONS
;; ========================================

(define-public (verify-security-token (entry-id uint) (token-value uint) (operation-label (string-ascii 32)))
  (let
    (
      (record-check (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
      (permission-check (unwrap! (map-get? access-permissions { entry-id: entry-id, viewer-wallet: tx-sender }) ERR_VIEW_PERMISSION_DENIED))
      (computed-hash (+ entry-id block-height (get mass-grams record-check)))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (has-view-permission entry-id tx-sender) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (> (len operation-label) u0) ERR_INVALID_CATALOG_ID)
    (asserts! (< (len operation-label) u33) ERR_INVALID_CATALOG_ID)
    (asserts! (> token-value u0) ERR_INVALID_TOKEN_DATA)

    (asserts! (is-eq (mod computed-hash u1000) (mod token-value u1000)) ERR_INVALID_TOKEN_DATA)

    (map-set access-permissions
      { entry-id: entry-id, viewer-wallet: tx-sender }
      (merge permission-check { granted-at-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (log-access-event (entry-id uint) (event-type (string-ascii 32)) (event-metadata (string-ascii 96)))
  (let
    (
      (record-check (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (has-view-permission entry-id tx-sender) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (> (len event-type) u0) ERR_INVALID_CATALOG_ID)
    (asserts! (< (len event-type) u33) ERR_INVALID_CATALOG_ID)
    (asserts! (> (len event-metadata) u0) ERR_INVALID_CATALOG_ID)
    (asserts! (< (len event-metadata) u97) ERR_INVALID_CATALOG_ID)

    (map-set access-permissions
      { entry-id: entry-id, viewer-wallet: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (verify-entry-integrity (entry-id uint))
  (let
    (
      (record-data (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
      (curator-permission (map-get? access-permissions { entry-id: entry-id, viewer-wallet: (get curator-address record-data) }))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-curator-of-entry entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)

    (asserts! (is-some curator-permission) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (and (> (len (get catalog-name record-data)) u0) (< (len (get catalog-name record-data)) u65)) ERR_INVALID_CATALOG_ID)
    (asserts! (and (> (get mass-grams record-data) u0) (< (get mass-grams record-data) u1000000000)) ERR_WEIGHT_BOUNDS_VIOLATION)
    (asserts! (and (> (len (get source-location record-data)) u0) (< (len (get source-location record-data)) u33)) ERR_INVALID_SOURCE_COORDS)
    (asserts! (and (> (len (get description-text record-data)) u0) (< (len (get description-text record-data)) u129)) ERR_INVALID_CATALOG_ID)
    (asserts! (validate-all-labels (get classification-labels record-data)) ERR_INVALID_CATALOG_ID)

    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE OVERRIDE OPERATIONS
;; ========================================

(define-public (emergency-curator-reassignment (entry-id uint) (emergency-curator principal) (reason-text (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_AUTHORITY) ERR_UNAUTHORIZED_ACTION)
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (validate-principal-address emergency-curator) ERR_PRINCIPAL_FORMAT_ERROR)
    (asserts! (> (len reason-text) u0) ERR_INVALID_CATALOG_ID)
    (asserts! (< (len reason-text) u65) ERR_INVALID_CATALOG_ID)
    (asserts! (not (is-eq emergency-curator (get curator-address record-data))) ERR_INVALID_TOKEN_DATA)

    (map-set catalog-records
      { entry-id: entry-id }
      (merge record-data { curator-address: emergency-curator })
    )

    (map-set access-permissions
      { entry-id: entry-id, viewer-wallet: emergency-curator }
      {
        can-view: true,
        granted-by: CONTRACT_AUTHORITY,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (purge-all-permissions (entry-id uint))
  (let
    (
      (record-check (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-curator-of-entry entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-set access-permissions
      { entry-id: entry-id, viewer-wallet: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)


;; ========================================
;; VALIDATION HELPER FUNCTIONS
;; ========================================

(define-private (is-valid-single-label (label-text (string-ascii 32)))
  (and 
    (> (len label-text) u0)
    (< (len label-text) u33)
  )
)

(define-private (validate-all-labels (label-set (list 10 (string-ascii 32))))
  (and
    (> (len label-set) u0)
    (<= (len label-set) u10)
    (is-eq (len (filter is-valid-single-label label-set)) (len label-set))
  )
)

(define-private (entry-is-registered (entry-id uint))
  (is-some (map-get? catalog-records { entry-id: entry-id }))
)

(define-private (is-curator-of-entry (entry-id uint) (wallet-address principal))
  (match (map-get? catalog-records { entry-id: entry-id })
    record-data (is-eq (get curator-address record-data) wallet-address)
    false
  )
)

(define-private (has-view-permission (entry-id uint) (wallet-address principal))
  (match (map-get? access-permissions { entry-id: entry-id, viewer-wallet: wallet-address })
    permission-data (get can-view permission-data)
    false
  )
)

(define-private (bookmark-is-active (entry-id uint) (wallet-address principal))
  (is-some (map-get? user-bookmarks { user-wallet: wallet-address, bookmarked-entry: entry-id }))
)

(define-private (validate-principal-address (wallet-principal principal))
  (not (is-eq wallet-principal 'ST000000000000000000002AMW42H))
)

(define-private (get-entry-mass (entry-id uint))
  (default-to u0 
    (get mass-grams 
      (map-get? catalog-records { entry-id: entry-id })
    )
  )
)

;; ========================================
;; CATALOG ENTRY OPERATIONS
;; ========================================

(define-public (register-new-entry (name-text (string-ascii 64)) (mass-value uint) (location-text (string-ascii 32)) 
                                   (desc-text (string-ascii 128)) (label-list (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get total-catalog-entries) u1))
    )
    (asserts! (> (len name-text) u0) ERR_INVALID_CATALOG_ID)
    (asserts! (< (len name-text) u65) ERR_INVALID_CATALOG_ID)
    (asserts! (> mass-value u0) ERR_WEIGHT_BOUNDS_VIOLATION)
    (asserts! (< mass-value u1000000000) ERR_WEIGHT_BOUNDS_VIOLATION)
    (asserts! (> (len location-text) u0) ERR_INVALID_SOURCE_COORDS)
    (asserts! (< (len location-text) u33) ERR_INVALID_SOURCE_COORDS)
    (asserts! (> (len desc-text) u0) ERR_INVALID_CATALOG_ID)
    (asserts! (< (len desc-text) u129) ERR_INVALID_CATALOG_ID)
    (asserts! (validate-all-labels label-list) ERR_INVALID_CATALOG_ID)

    (map-insert catalog-records
      { entry-id: new-entry-id }
      {
        catalog-name: name-text,
        curator-address: tx-sender,
        mass-grams: mass-value,
        block-registered: block-height,
        source-location: location-text,
        description-text: desc-text,
        classification-labels: label-list
      }
    )

    (map-insert access-permissions
      { entry-id: new-entry-id, viewer-wallet: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (var-set total-catalog-entries new-entry-id)
    (ok new-entry-id)
  )
)

(define-public (update-catalog-entry (entry-id uint) (new-name (string-ascii 64)) (new-mass uint) 
                                     (new-location (string-ascii 32)) (new-desc (string-ascii 128)) 
                                     (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (existing-record (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get curator-address existing-record) tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len new-name) u0) ERR_INVALID_CATALOG_ID)
    (asserts! (< (len new-name) u65) ERR_INVALID_CATALOG_ID)
    (asserts! (> new-mass u0) ERR_WEIGHT_BOUNDS_VIOLATION)
    (asserts! (< new-mass u1000000000) ERR_WEIGHT_BOUNDS_VIOLATION)
    (asserts! (> (len new-location) u0) ERR_INVALID_SOURCE_COORDS)
    (asserts! (< (len new-location) u33) ERR_INVALID_SOURCE_COORDS)
    (asserts! (> (len new-desc) u0) ERR_INVALID_CATALOG_ID)
    (asserts! (< (len new-desc) u129) ERR_INVALID_CATALOG_ID)
    (asserts! (validate-all-labels new-labels) ERR_INVALID_CATALOG_ID)

    (map-set catalog-records
      { entry-id: entry-id }
      (merge existing-record { 
        catalog-name: new-name, 
        mass-grams: new-mass, 
        source-location: new-location, 
        description-text: new-desc, 
        classification-labels: new-labels 
      })
    )
    (ok true)
  )
)

(define-public (delete-catalog-entry (entry-id uint))
  (let
    (
      (record-to-delete (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get curator-address record-to-delete) tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-delete catalog-records { entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; BOOKMARK MANAGEMENT
;; ========================================

(define-public (add-to-bookmarks (entry-id uint))
  (let
    (
      (record-check (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (has-view-permission entry-id tx-sender) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (not (bookmark-is-active entry-id tx-sender)) ERR_BOOKMARK_EXISTS)

    (map-insert user-bookmarks
      { user-wallet: tx-sender, bookmarked-entry: entry-id }
      {
        bookmark-created-block: block-height,
        bookmark-updated-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-from-bookmarks (entry-id uint))
  (let
    (
      (record-check (unwrap! (map-get? catalog-records { entry-id: entry-id }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-registered entry-id) ERR_ENTRY_MISSING)
    (asserts! (bookmark-is-active entry-id tx-sender) ERR_BOOKMARK_NOT_FOUND)

    (map-delete user-bookmarks { user-wallet: tx-sender, bookmarked-entry: entry-id })
    (ok true)
  )
)

(define-read-only (check-bookmark-status (entry-id uint))
  (ok (bookmark-is-active entry-id tx-sender))
)



