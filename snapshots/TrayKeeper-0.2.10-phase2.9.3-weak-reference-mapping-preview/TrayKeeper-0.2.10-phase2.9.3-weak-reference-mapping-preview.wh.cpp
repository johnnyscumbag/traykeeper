// ==WindhawkMod==
// @id              traykeeper
// @name            TrayKeeper
// @description     Preserves notification-area icon ordering and places new icons at the end while allowing manual changes.
// @version         0.2.10-phase2.9.3-integration
// @author          johnnyscumbag
// @github          https://github.com/johnnyscumbag
// @homepage        https://github.com/johnnyscumbag/traykeeper
// @license         MIT
// @include         explorer.exe
// @architecture    x86-64
// @compilerOptions -ladvapi32 -lole32 -lcomctl32
// ==/WindhawkMod==

// ==WindhawkModReadme==
/*
# TrayKeeper

TrayKeeper is an independent Windhawk mod based on Tray Order Lock by Yusseter.
This Phase 2.9.3 integration preview continues the Phase 2.9.2 work and preserves
canonical icon ordering using the existing V200 local-storage format with V200
persistence enabled. It reports the Windows build and emits diagnostics for icon
construction, logical identity, startup and overflow collection snapshots, move
requests, `IsPromoted` changes, and internal restoration. The live-icon mapping
stores weak references rather than long-lived raw COM object pointers; lookups
resolve a temporary strong reference for the operation. This candidate built
successfully with Windhawk's bundled compiler but has not been installed or
runtime-tested in Windhawk.

Inherited Tray Order Lock 0.2.0 behavior adds persistent manual ordering and
automatic restoration of known tray icons.

Inherited functionality from Tray Order Lock 0.2.0:

- Lock all reordering:
  preserves the 0.1.0 behavior and blocks tray move requests.
- Preserve order, allow manual changes:
  allows Windows to perform manual tray moves and learns the resulting
  canonical logical order.
- Canonical logical order is persisted in Windhawk local storage and survives
  complete Explorer process restarts.
- Live NotificationAreaIcon2 objects are mapped to the 64-bit
  NotifyIconSettings/UIOrderList identity used by Windows.
- Manual moves use the live ABI-to-Windows-identity mapping whenever available.
- A conservative UIOrderList before/after comparison remains as a fallback for
  icons which were constructed before the live mapping hook was installed.

Logical identity uses:

- UID plus executable path when both are available, with recognized version
  directory normalization.
- IconGuid for packaged icons without a UID, so retained package versions do
  not collapse into one identity.
- Package family only when the stronger values above are unavailable.

When a versioned WindowsApps path changes, a unique prior canonical version
with the same UID, package family, and executable-relative path can be adopted
in place. Its prior `IsPromoted` state is restored before the V200 slot is
replaced. Ambiguous or incomplete evidence is logged and left untouched. This
restoration uses the prior Windows registry state; TrayKeeper does not persist a
separate user-configurable visibility preference in its canonical-order data.

Ambiguous or unsupported logical identities are not learned automatically.

In Preserve order mode, returning known icons are restored automatically when
their live canonical relation is violated. Restoration uses Windows' own
NotificationAreaIconManager2::MoveIcon path and never writes UIOrderList
directly. New icons can either keep Windows' default position or be placed at
the end of the overflow area. Ambiguous icons are left untouched.

TrayKeeper retains its V200 storage names, settings, visibility restoration,
strict predecessor checks, transactional slot replacement and diagnostic
logging. The upstream identity-continuity analyzer is used only when its
canonical candidate agrees with TrayKeeper's unique registry predecessor.
Deferred retries retain logical identities rather than COM pointers and reacquire
the live overflow icon for each retry.

The Tray Order Lock attribution and original MIT license are retained in the
TrayKeeper repository.
*/
// ==/WindhawkModReadme==

// ==WindhawkModSettings==
/*
- traykeeperOrderingBehavior: lockAll
  $name: Ordering behavior
  $options:
    - lockAll: Lock all reordering
    - preserveManual: Preserve order, allow manual changes

- traykeeperNewIconBehavior: windowsDefault
  $name: New icon placement
  $options:
    - windowsDefault: Use Windows default position
    - placeAtEnd: Place new icons at the end
*/
// ==/WindhawkModSettings==

#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <unknwn.h>
#include <windhawk_utils.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>
#include <weakreference.h>

#define TOR_LOG(...) Wh_Log(__VA_ARGS__)

namespace {

constexpr wchar_t kNotifyIconSettingsPath[] =
    L"Control Panel\\NotifyIconSettings";

constexpr wchar_t kUIOrderListValueName[] =
    L"UIOrderList";

constexpr wchar_t kIsPromotedValueName[] =
    L"IsPromoted";

constexpr wchar_t kCanonicalOrderValueName[] =
    L"TrayKeeperCanonicalOrderV200";

constexpr wchar_t kCanonicalStorageHeader[] =
    L"TRAYKEEPER_V200";

constexpr wchar_t kIdentityStateV1ValueName[] =
    L"TrayKeeperIdentityStateV1";
constexpr wchar_t kIdentityStateV1Header[] =
    L"TRAYKEEPER_IDENTITY_V1";
constexpr wchar_t kIdentityOrderV1ValueName[] =
    L"TrayKeeperCanonicalOrderV1";
constexpr wchar_t kIdentityOrderV1Header[] =
    L"TRAYKEEPER_ORDER_V1";
constexpr std::size_t kMaximumIdentityStoreChars = 262144;
// Phase 2.9.3 preview: keep V200 order persistence and identity migration intact.
constexpr bool kIdentityV1DiagnosticsEnabled = false;

constexpr std::size_t kMaximumStoredOrderChars =
    262144;

// Startup diagnostics retry on the existing five-second capture cadence.
constexpr ULONGLONG kStartupIdentityEmptyWaitMs = 30000;
constexpr unsigned int kStartupIdentityStableSamples = 2;

constexpr int kOverflowLocation =
    1;

constexpr DWORD kPendingNewIconPlacementLifetimeMs =
    30000;

constexpr ULONGLONG kPendingNewIconPlacementRetryIntervalMs =
    75;

constexpr unsigned int kPendingNewIconPlacementMaxAttempts =
    8;

enum class OrderingBehavior {
    LockAll = 0,
    PreserveManual = 1,
};

enum class NewIconBehavior {
    WindowsDefault = 0,
    PlaceAtEnd = 1,
};

struct UIOrderSnapshot {
    bool valid = false;
    LONG status = ERROR_SUCCESS;

    std::vector<std::uint64_t> entries;
};

struct LogicalSnapshotEntry {
    std::uint64_t identity = 0;
    std::wstring key;
    bool unique = false;
};

struct ContinuityIdentityMetadata {
    bool guidBacked = false;

    DWORD uid = 0;
    std::wstring tooltip;

    std::wstring normalizedExecutablePath;
    std::vector<unsigned int> packageVersion;

    std::vector<BYTE> iconSnapshot;
    // Only icon of its executable in this package version, so updated artwork may still match.
    bool soleVersionIcon = false;
};

struct ContinuityGroupAnalysis {
    std::vector<std::uint64_t> identities;
    std::vector<std::wstring> keys;
    bool ambiguous = false;
    bool metadataConfirmed = false;

    unsigned int canonicalMembers = 0;

    std::size_t earliestCanonicalIndex = 0;
    std::uint64_t earliestCanonicalIdentity = 0;
    std::wstring earliestCanonicalKey;
};

std::mutex g_volatileUidMutex;
std::vector<std::pair<std::wstring, std::wstring>> g_volatileUidHistory;
std::mutex g_packageHistoryMutex;
std::vector<std::pair<std::wstring, std::wstring>> g_packageHistory;
constexpr std::size_t kPackageHistoryChars = 131072;

struct ApplicationRecord {
    std::wstring applicationId;
    std::wstring identityKind;
    std::wstring identityValue;
    unsigned int createdAtSchema = 1;
};

struct AliasRecord {
    std::wstring iconId;
    std::wstring scope;
    std::wstring kind;
    std::wstring value;
    std::wstring evidence;
    unsigned int firstSeenSchema = 1;
    unsigned int lastSeenSchema = 1;
};

struct IconRecord {
    std::wstring iconId;
    std::wstring applicationId;
    std::wstring state;
    std::wstring legacyKey;
    std::vector<AliasRecord> aliases;
    unsigned int createdAtSchema = 1;
};

enum class IdentityResolverOutcome {
    UniqueMatch,
    NoMatch,
    Ambiguous,
    Conflict,
};

struct IdentityResolverResult {
    IdentityResolverOutcome outcome = IdentityResolverOutcome::NoMatch;
    std::vector<std::wstring> candidateIconIds;
    std::vector<std::wstring> supportingEvidence;
    std::vector<std::wstring> conflictingEvidence;
    std::wstring reason;
};

struct IdentityOrderEntry {
    std::wstring iconId;
    std::wstring legacyKey;
    bool legacyPlaceholder = false;
};

struct IdentityEvidence {
    std::wstring kind;
    std::wstring value;
    bool iconScoped = false;
};

struct IdentityStateV1 {
    bool valid = false;
    std::vector<ApplicationRecord> applications;
    std::vector<IconRecord> icons;
};

struct IdentityLearningResult {
    IdentityResolverOutcome resolverOutcome = IdentityResolverOutcome::NoMatch;
    std::vector<std::wstring> candidateIconIds;
    std::vector<std::wstring> supportingEvidence;
    std::vector<std::wstring> conflictingEvidence;
    std::wstring applicationId;
    std::wstring iconId;
    std::wstring decision = L"unresolved";
    std::wstring reason;
    std::wstring resolverReason;
    std::wstring iconState;
    bool createdApplication = false;
    bool createdIcon = false;
};

struct AdoptComReferenceTag {};
constexpr AdoptComReferenceTag kAdoptComReference{};

template <typename T>
class ComPtr {
public:
    ComPtr() = default;

    ComPtr(T* pointer, AdoptComReferenceTag) : pointer_(pointer) {}

    ComPtr(const ComPtr& other) : pointer_(other.pointer_) {
        if (pointer_) {
            pointer_->AddRef();
        }
    }

    ComPtr(ComPtr&& other) noexcept
        : pointer_(std::exchange(other.pointer_, nullptr)) {}

    ComPtr& operator=(const ComPtr& other) {
        if (this != &other) {
            ComPtr copy(other);
            swap(copy);
        }
        return *this;
    }

    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            reset();
            pointer_ = std::exchange(other.pointer_, nullptr);
        }
        return *this;
    }

    ~ComPtr() {
        reset();
    }

    T* get() const {
        return pointer_;
    }

    explicit operator bool() const {
        return pointer_ != nullptr;
    }

    T** put() {
        reset();
        return &pointer_;
    }

    void attach(T* pointer) {
        if (pointer_ != pointer) {
            reset();
            pointer_ = pointer;
        }
    }

    void reset() {
        T* old = std::exchange(pointer_, nullptr);
        if (old) {
            old->Release();
        }
    }

    void swap(ComPtr& other) noexcept {
        std::swap(pointer_, other.pointer_);
    }

private:
    T* pointer_ = nullptr;
};

struct LiveIdentityMapping {
    // These are numeric address keys only. They are never dereferenced or used
    // as object handles; the weak reference is the sole stored lifetime link.
    std::uintptr_t implementationAddress = 0;
    std::uintptr_t abiAddress = 0;
    std::uint64_t instanceToken = 0;
    std::uint64_t windowsIdentity = 0;
    bool abiHasReference = false;
    std::shared_ptr<ComPtr<IWeakReference>> weakReference;
    // Populated only in a lookup result, never in the shared mapping table.
    ComPtr<IUnknown> resolvedIcon;
};

struct LiveOverflowEntry {
    // Historical pointer value for diagnostics only, never dereferenced.
    std::uintptr_t itemAddress = 0;
    std::uint64_t windowsIdentity = 0;
    std::wstring logicalKey;
    HRESULT acquisitionResult = E_FAIL;

    bool acquired = false;
    bool mapped = false;
    bool uniqueLogical = false;
};

struct LiveOverflowSnapshot {
    bool valid = false;
    const wchar_t* failureStage = L"not-started";
    const wchar_t* diagnosticCaptureStatus = L"not-started";

    HRESULT getterResult = E_FAIL;
    HRESULT vectorQueryResult = E_FAIL;
    HRESULT sizeResult = E_FAIL;

    unsigned int size = 0;
    unsigned int mappedEntries = 0;

    bool targetFound = false;
    unsigned int targetIndex = 0;

    std::vector<LiveOverflowEntry> entries;
};

struct LiveVisibleMembership {
    bool valid = false;
    const wchar_t* failureStage = L"not-started";
    unsigned int size = 0;
    bool targetFound = false;
    unsigned int targetIndex = 0;
    std::vector<std::wstring> logicalKeys;
};

struct PendingNewIconPlacement {
    std::wstring key;
    std::uint64_t windowsIdentity = 0;
    DWORD taskbarThreadId = 0;
    ULONGLONG createdTick = 0;
    ULONGLONG lastAttemptTick = 0;
    unsigned int attempts = 0;
    std::uint64_t generation = 0;
    bool threadMismatchLogged = false;
    bool retryIntervalSkipLogged = false;
    bool canonicalRestore = false;
};

using NotificationAreaIcon2_Constructor_t =
    void(__cdecl*)(
        void* pThis,
        void* identityRvalueReference,
        void* settingsPairReference
    );

using NotificationAreaIcon_QueryInterface_t =
    int(__cdecl*)(
        void* iconImplementation,
        const GUID& interfaceId,
        void** result
    );

using NotificationAreaIcon_FindInterface_t =
    void*(__cdecl*)(
        void* iconImplementation,
        const GUID& interfaceId
    );

using NotificationAreaIconManager_AddVisible_t =
    void(__cdecl*)(
        void* pThis,
        void* iconImplementation
    );

using NotificationAreaIconManager_MoveIcon_t =
    void(__cdecl*)(
        void* pThis,
        void* notificationAreaIconValue,
        int location,
        unsigned int index
    );

using TaskbarModel_GetOverflowIcons_t =
    int(__cdecl*)(
        void* pThis,
        void** result
    );

using Vector_GetAt_t =
    HRESULT(STDMETHODCALLTYPE*)(
        void* pThis,
        unsigned int index,
        void** value
    );

using Vector_GetSize_t =
    HRESULT(STDMETHODCALLTYPE*)(
        void* pThis,
        unsigned int* size
    );

using TaskbarModel_MoveNotificationAreaIcon_t =
    int(__cdecl*)(
        void* pThis,
        void* notificationAreaIconAbi,
        int location,
        unsigned int index
    );

using CreateWindowExW_t =
    decltype(&CreateWindowExW);

NotificationAreaIcon2_Constructor_t
    NotificationAreaIcon2_Constructor_Target =
        nullptr;

NotificationAreaIcon2_Constructor_t
    NotificationAreaIcon2_Constructor_Original =
        nullptr;

NotificationAreaIcon_QueryInterface_t
    NotificationAreaIcon_QueryInterface =
        nullptr;

NotificationAreaIcon_FindInterface_t
    NotificationAreaIcon_FindInterface =
        nullptr;

NotificationAreaIconManager_AddVisible_t
    NotificationAreaIconManager_AddVisible_Original =
        nullptr;

NotificationAreaIconManager_MoveIcon_t
    NotificationAreaIconManager_MoveIcon =
        nullptr;

TaskbarModel_GetOverflowIcons_t
    TaskbarModel_GetOverflowIcons_Original =
        nullptr;

TaskbarModel_GetOverflowIcons_t
    TaskbarModel_GetVisibleIcons_Target =
        nullptr;

TaskbarModel_GetOverflowIcons_t
    TaskbarModel_GetVisibleIcons_Original =
        nullptr;

TaskbarModel_MoveNotificationAreaIcon_t
    TaskbarModel_MoveNotificationAreaIcon_Original =
        nullptr;

const GUID* g_notificationAreaIconInterfaceId =
    nullptr;

const GUID* g_taskbarModel3InterfaceId =
    nullptr;
const GUID* g_taskbarModel5InterfaceId = nullptr;

const GUID* g_notificationAreaIconVectorId =
    nullptr;

CreateWindowExW_t
    CreateWindowExW_Original =
        nullptr;

std::atomic<void*> g_taskbarModel6 =
    nullptr;
std::atomic<DWORD> g_taskbarModelThreadId = 0;
thread_local void* g_pendingRetryTaskbarModel5 = nullptr;
std::atomic<HWND> g_pendingRetryWindow = nullptr;
std::mutex g_pendingNewIconRetryLifecycleMutex;
constexpr UINT_PTR kPendingNewIconRetryTimerId = 0x54524B52;
const UINT kPendingNewIconRetryStopMessage = RegisterWindowMessageW(
    L"Windhawk_TrayKeeper_StopPendingNewIconRetry");
std::atomic<bool> g_pendingNewIconRetryStopping = false;

std::atomic<bool> g_taskbarHooksInitializing =
    false;

std::atomic<bool> g_taskbarHooksInitialized =
    false;

std::atomic<int> g_traykeeperOrderingBehavior =
    static_cast<int>(
        OrderingBehavior::LockAll
    );

std::atomic<int> g_traykeeperNewIconBehavior =
    static_cast<int>(
        NewIconBehavior::WindowsDefault
    );

std::atomic<unsigned long long> g_blockedMoveCount =
    0;

std::atomic<unsigned long long> g_allowedMoveCount =
    0;

std::atomic<unsigned long long> g_learnedMoveCount =
    0;

std::atomic<unsigned long long> g_skippedLearningCount =
    0;

std::atomic<unsigned long long> g_liveConstructorCount =
    0;

std::atomic<unsigned long long> g_liveMappingCount =
    0;

std::atomic<unsigned long long> g_liveMappedMoveCount =
    0;

std::atomic<unsigned long long> g_registryFallbackMoveCount =
    0;

std::atomic<unsigned long long> g_visibleAddCount =
    0;

std::atomic<unsigned long long> g_overflowGetterCount =
    0;

std::atomic<unsigned long long> g_restoreObservationCount =
    0;

std::atomic<unsigned long long> g_restoreKnownCandidateCount =
    0;

std::atomic<unsigned long long> g_restoreNewIconCount =
    0;

std::atomic<unsigned long long> g_restoreSkipCount =
    0;

std::atomic<unsigned long long> g_restoreMoveAttemptCount =
    0;

std::atomic<unsigned long long> g_restoreMoveObservedCount =
    0;

std::atomic<unsigned long long> g_restoreMoveVerifiedCount =
    0;

std::atomic<unsigned long long> g_internalForwardedMoveCount =
    0;

std::atomic<unsigned long long> g_restoreSuppressedTaskbarMoveCount =
    0;

std::mutex g_canonicalMutex;

std::vector<std::wstring> g_canonicalOrder;
std::vector<std::wstring> g_persistedCanonicalOrder;
std::mutex g_identityV1Mutex;
IdentityStateV1 g_identityStateV1;
bool g_identityV1RuntimeInitialized = false;
std::vector<IdentityOrderEntry> g_identityOrderV1;
bool g_identityOrderV1Valid = false;
std::wstring g_identityV1V200PreviewHash;
bool g_identityV1V200PreviewValid = false;
std::mutex g_identityV1PreviewMutex;
std::wstring g_identityV1V200PreviewText;

constexpr std::size_t kIdentityDiagnosticQueueCapacity = 64;
constexpr std::size_t kIdentityDiagnosticRecentCapacity = 128;
struct RecentIdentityDiagnostic {
    std::uint64_t identity = 0;
    ULONGLONG tick = 0;
};
std::mutex g_identityDiagnosticQueueMutex;
std::array<std::uint64_t, kIdentityDiagnosticQueueCapacity> g_identityDiagnosticQueue{};
std::size_t g_identityDiagnosticQueueHead = 0;
std::size_t g_identityDiagnosticQueueCount = 0;
std::array<RecentIdentityDiagnostic, kIdentityDiagnosticRecentCapacity>
    g_recentIdentityDiagnostics{};
std::size_t g_recentIdentityDiagnosticNext = 0;
std::mutex g_identityDiagnosticLifecycleMutex;
HANDLE g_identityDiagnosticWorkEvent = nullptr;
HANDLE g_identityDiagnosticStopEvent = nullptr;
HANDLE g_identityDiagnosticThread = nullptr;
std::atomic<bool> g_identityDiagnosticWorkerEnabled = false;
std::atomic<unsigned long long> g_identityDiagnosticDropped = 0;
std::atomic<bool> g_identityV1SelfTestPassed = false;

bool g_canonicalLoadedFromStorage =
    false;

std::mutex g_liveMappingMutex;

std::vector<LiveIdentityMapping> g_liveMappings;
std::atomic<std::uint64_t> g_nextLiveMappingToken = 0;

// Diagnostics only: asynchronously watches NotifyIconSettings so registry
// visibility changes can be correlated with the synchronous move hooks.
std::atomic<bool> g_registryWatcherStop = false;
HANDLE g_registryWatcherThread = nullptr;
HANDLE g_registryWatcherStopEvent = nullptr;
std::mutex g_registryWatcherLifecycleMutex;
std::atomic<ULONGLONG> g_lastVisibleCollectionDiagnosticTick = 0;
std::atomic<unsigned long long> g_diagnosticCaptureSequence = 0;
std::atomic<bool> g_startupIdentityDiagnosticsLogged = false;
std::mutex g_startupIdentityCaptureMutex;
bool g_startupIdentityCaptureClockStarted = false;
ULONGLONG g_startupIdentityCaptureStartTick = 0;
unsigned int g_startupIdentityStableSampleCount = 0;
std::wstring g_startupIdentityPreviousSignature;
bool g_startupIdentitySamplesRemainedEmpty = true;
std::atomic<unsigned long long> g_visibleCollectionGetterCount = 0;
std::atomic<bool> g_identityCaptureReadyLogged = false;
std::mutex g_pendingNewIconPlacementMutex;
std::map<std::wstring, PendingNewIconPlacement>
    g_pendingNewIconPlacements;
std::atomic<unsigned int> g_pendingNewIconPlacementCount = 0;
std::atomic<std::uint64_t> g_pendingNewIconPlacementGeneration = 0;
HANDLE g_pendingNewIconPlacementTimerQueue = nullptr;
std::mutex g_pendingNewIconPlacementLifecycleMutex;
std::atomic<bool> g_pendingNewIconPlacementShuttingDown = false;
thread_local bool g_processingPendingNewIconPlacements = false;
std::mutex g_registrySnapshotMutex;
std::map<std::uint64_t, DWORD> g_lastPromotedValues;
std::mutex g_internalMoveWindowMutex;
std::map<std::uint64_t, ULONGLONG> g_recentInternalMoveWindows;

thread_local unsigned int g_internalMoveDepth =
    0;

thread_local unsigned int g_taskbarMoveDepth =
    0;

std::wstring ToLower(
    std::wstring value
) {
    std::transform(
        value.begin(),
        value.end(),
        value.begin(),
        [](
            wchar_t character
        ) {
            return
                static_cast<wchar_t>(
                    std::towlower(
                        character
                    )
                );
        }
    );

    return value;
}

std::wstring NormalizeSlashes(
    std::wstring path
) {
    std::replace(
        path.begin(),
        path.end(),
        L'/',
        L'\\'
    );

    return path;
}

bool StartsWithOrdinalIgnoreCase(
    const std::wstring& value,
    const std::wstring& prefix
) {
    if (
        value.size() <
        prefix.size()
    ) {
        return false;
    }

    for (
        std::size_t index = 0;
        index <
            prefix.size();
        index++
    ) {
        if (
            std::towlower(
                value[index]
            ) !=
            std::towlower(
                prefix[index]
            )
        ) {
            return false;
        }
    }

    return true;
}

bool IsNumericDottedVersionCore(
    const std::wstring& value
) {
    if (
        value.empty()
    ) {
        return false;
    }

    bool digitSeen =
        false;

    bool dotSeen =
        false;

    for (
        wchar_t character :
        value
    ) {
        if (
            character >=
                L'0' &&
            character <=
                L'9'
        ) {
            digitSeen =
                true;

            continue;
        }

        if (
            character ==
            L'.'
        ) {
            dotSeen =
                true;

            continue;
        }

        return false;
    }

    return
        digitSeen &&
        dotSeen;
}

bool LooksLikeVersionDirectory(
    std::wstring candidate
) {
    candidate =
        ToLower(
            candidate
        );

    if (
        StartsWithOrdinalIgnoreCase(
            candidate,
            L"app-"
        )
    ) {
        candidate.erase(
            0,
            4
        );
    } else if (
        StartsWithOrdinalIgnoreCase(
            candidate,
            L"version-"
        )
    ) {
        candidate.erase(
            0,
            8
        );
    } else if (
        candidate.size() >=
            2 &&
        candidate[0] ==
            L'v' &&
        candidate[1] >=
            L'0' &&
        candidate[1] <=
            L'9'
    ) {
        candidate.erase(
            0,
            1
        );
    }

    return
        IsNumericDottedVersionCore(
            candidate
        );
}

std::wstring BuildVersionNormalizedPath(
    const std::wstring& executablePath
) {
    const std::wstring path =
        ToLower(
            NormalizeSlashes(
                executablePath
            )
        );

    if (
        path.empty()
    ) {
        return path;
    }

    std::wstring result;

    std::size_t segmentStart =
        0;

    bool firstSegment =
        true;

    while (
        segmentStart <=
        path.size()
    ) {
        const std::size_t separator =
            path.find(
                L'\\',
                segmentStart
            );

        const std::size_t segmentEnd =
            separator ==
                    std::wstring::npos
                ? path.size()
                : separator;

        const std::wstring segment =
            path.substr(
                segmentStart,
                segmentEnd -
                    segmentStart
            );

        if (
            !firstSegment
        ) {
            result +=
                L'\\';
        }

        const bool isLastSegment =
            separator ==
            std::wstring::npos;

        if (
            !isLastSegment &&
            LooksLikeVersionDirectory(
                segment
            )
        ) {
            result +=
                L"<version>";
        } else {
            result +=
                segment;
        }

        firstSegment =
            false;

        if (
            separator ==
            std::wstring::npos
        ) {
            break;
        }

        segmentStart =
            separator +
            1;
    }

    return result;
}

bool ContainsText(
    const wchar_t* text,
    const wchar_t* expected
) {
    return
        text &&
        expected &&
        std::wcsstr(
            text,
            expected
        ) !=
        nullptr;
}

std::wstring MakeTrayEntrySubkey(
    std::uint64_t identity
) {
    return
        std::wstring(
            kNotifyIconSettingsPath
        ) +
        L"\\" +
        std::to_wstring(
            identity
        );
}

std::wstring QueryStringValue(
    const std::wstring& subkey,
    const wchar_t* valueName
) {
    DWORD registryType =
        REG_NONE;

    DWORD requiredBytes =
        0;

    LONG status =
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.c_str(),
            valueName,
            RRF_RT_REG_SZ |
                RRF_RT_REG_EXPAND_SZ,
            &registryType,
            nullptr,
            &requiredBytes
        );

    if (
        status !=
            ERROR_SUCCESS ||
        requiredBytes ==
            0
    ) {
        return L"";
    }

    std::vector<wchar_t> buffer(
        requiredBytes /
                sizeof(
                    wchar_t
                ) +
            1,
        L'\0'
    );

    DWORD actualBytes =
        requiredBytes;

    status =
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.c_str(),
            valueName,
            RRF_RT_REG_SZ |
                RRF_RT_REG_EXPAND_SZ,
            &registryType,
            buffer.data(),
            &actualBytes
        );

    if (
        status !=
        ERROR_SUCCESS
    ) {
        return L"";
    }

    buffer.back() =
        L'\0';

    return
        std::wstring(
            buffer.data()
        );
}

bool QueryDwordValue(
    const std::wstring& subkey,
    const wchar_t* valueName,
    DWORD* value
) {
    if (
        !value
    ) {
        return false;
    }

    DWORD registryType =
        REG_NONE;

    DWORD result =
        0;

    DWORD resultBytes =
        sizeof(
            result
        );

    const LONG status =
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.c_str(),
            valueName,
            RRF_RT_REG_DWORD,
            &registryType,
            &result,
            &resultBytes
        );

    if (
        status !=
            ERROR_SUCCESS ||
        registryType !=
            REG_DWORD ||
        resultBytes !=
            sizeof(
                result
            )
    ) {
        return false;
    }

    *value =
        result;

    return true;
}

bool QueryIconGuid(
    const std::wstring& subkey,
    std::wstring* guidText
) {
    if (
        !guidText
    ) {
        return false;
    }

    guidText->clear();

    DWORD registryType =
        REG_NONE;

    DWORD requiredBytes =
        0;

    LONG status =
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.c_str(),
            L"IconGuid",
            RRF_RT_ANY,
            &registryType,
            nullptr,
            &requiredBytes
        );

    if (
        status !=
            ERROR_SUCCESS ||
        requiredBytes ==
            0
    ) {
        return false;
    }

    if (
        registryType ==
            REG_SZ ||
        registryType ==
            REG_EXPAND_SZ
    ) {
        *guidText =
            QueryStringValue(
                subkey,
                L"IconGuid"
            );

        if (
            guidText->empty()
        ) {
            return false;
        }

        *guidText =
            ToLower(
                *guidText
            );

        return true;
    }

    if (
        registryType !=
            REG_BINARY ||
        requiredBytes !=
            sizeof(
                GUID
            )
    ) {
        return false;
    }

    GUID guid{};

    DWORD actualBytes =
        sizeof(
            guid
        );

    status =
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.c_str(),
            L"IconGuid",
            RRF_RT_REG_BINARY,
            &registryType,
            &guid,
            &actualBytes
        );

    if (
        status !=
            ERROR_SUCCESS ||
        actualBytes !=
            sizeof(
                guid
            )
    ) {
        return false;
    }

    wchar_t buffer[
        64
    ]{};

    if (
        StringFromGUID2(
            guid,
            buffer,
            ARRAYSIZE(
                buffer
            )
        ) ==
        0
    ) {
        return false;
    }

    *guidText =
        ToLower(
            buffer
        );

    return true;
}

std::wstring BuildPackageFamilyKey(const std::wstring& executablePath) {
    const std::wstring path = ToLower(NormalizeSlashes(executablePath));
    constexpr wchar_t marker[] = L"\\windowsapps\\";
    const std::size_t markerAt = path.find(marker);
    if (markerAt == std::wstring::npos) return L"";

    const std::size_t packageStart = markerAt + ARRAYSIZE(marker) - 1;
    const std::size_t packageEnd = path.find(L'\\', packageStart);
    if (packageEnd == std::wstring::npos) return L"";

    const std::wstring fullName = path.substr(packageStart, packageEnd - packageStart);
    std::vector<std::wstring> fields;
    std::size_t start = 0;
    for (;;) {
        const std::size_t separator = fullName.find(L'_', start);
        fields.push_back(fullName.substr(start, separator == std::wstring::npos
            ? std::wstring::npos : separator - start));
        if (separator == std::wstring::npos) break;
        start = separator + 1;
    }

    // Package full names are Name_Version_Architecture_Resource_PublisherId.
    if (fields.size() != 5 || fields.front().empty() || fields.back().empty()) return L"";
    return L"package-family:" + fields.front() + L"_" + fields.back();
}

std::wstring BuildLogicalKey(
    std::uint64_t identity
) {
    const std::wstring subkey =
        MakeTrayEntrySubkey(
            identity
        );

    const std::wstring executablePath =
        QueryStringValue(
            subkey,
            L"ExecutablePath"
        );

    if (
        !executablePath.empty()
    ) {
        DWORD uid =
            0;

        if (
            QueryDwordValue(
                subkey,
                L"UID",
                &uid
            )
        ) {
            const std::wstring normalizedPath =
                BuildVersionNormalizedPath(
                    executablePath
                );

            if (
                !normalizedPath.empty()
            ) {
                return
                    L"uid:" +
                    std::to_wstring(
                        static_cast<unsigned long long>(
                            uid
                        )
                    ) +
                    L"|path:" +
                    normalizedPath;
            }
        }
    }

    const std::wstring packageFamilyKey = BuildPackageFamilyKey(executablePath);

    // Packaged icons without a UID can share one package-family key even when
    // Windows has retained several version-specific tray identities. Prefer
    // the registry's per-icon GUID when available so those entries do not
    // collapse into one logical icon.
    if (!packageFamilyKey.empty()) {
        std::wstring iconGuid;
        if (QueryIconGuid(subkey, &iconGuid)) {
            return L"guid:" + iconGuid;
        }
        return packageFamilyKey;
    }

    std::wstring iconGuid;

    if (
        QueryIconGuid(
            subkey,
            &iconGuid
        )
    ) {
        return
            L"guid:" +
            iconGuid;
    }

    return L"";
}

struct PackagedIconCanonicalIdentity {
    std::wstring uid;
    std::wstring packageFamily;
    std::wstring packageRelativePath;
};

bool GetPackagedIconCanonicalIdentity(
    const std::wstring& logicalKey,
    PackagedIconCanonicalIdentity* identity
) {
    if (!identity || logicalKey.compare(0, 4, L"uid:") != 0) {
        return false;
    }

    constexpr wchar_t kPathDelimiter[] = L"|path:";
    const std::size_t delimiter = logicalKey.find(kPathDelimiter, 4);
    if (delimiter == std::wstring::npos || delimiter == 4) {
        return false;
    }

    const std::wstring path = ToLower(NormalizeSlashes(
        logicalKey.substr(delimiter + ARRAYSIZE(kPathDelimiter) - 1)));
    const std::wstring packageFamily = BuildPackageFamilyKey(path);
    constexpr wchar_t kWindowsAppsMarker[] = L"\\windowsapps\\";
    const std::size_t markerAt = path.find(kWindowsAppsMarker);
    if (packageFamily.empty() || markerAt == std::wstring::npos) {
        return false;
    }

    const std::size_t packageStart =
        markerAt + ARRAYSIZE(kWindowsAppsMarker) - 1;
    const std::size_t packageEnd = path.find(L'\\', packageStart);
    if (packageEnd == std::wstring::npos || packageEnd + 1 >= path.size()) {
        return false;
    }

    identity->uid = logicalKey.substr(4, delimiter - 4);
    if (identity->uid.empty() || !std::all_of(
            identity->uid.begin(), identity->uid.end(),
            [](wchar_t c) { return c >= L'0' && c <= L'9'; })) {
        return false;
    }
    identity->packageFamily = packageFamily;
    identity->packageRelativePath = path.substr(packageEnd + 1);
    return !identity->packageRelativePath.empty();
}

bool FindUniqueCanonicalPackagedAlias(
    const std::vector<std::wstring>& canonical,
    const std::wstring& targetKey,
    std::size_t* canonicalIndex,
    unsigned int* candidateCount
) {
    if (canonicalIndex) *canonicalIndex = 0;
    if (candidateCount) *candidateCount = 0;

    PackagedIconCanonicalIdentity targetIdentity;
    if (!GetPackagedIconCanonicalIdentity(targetKey, &targetIdentity)) {
        return false;
    }

    unsigned int matches = 0;
    std::size_t matchedIndex = 0;
    for (std::size_t index = 0; index < canonical.size(); index++) {
        PackagedIconCanonicalIdentity candidateIdentity;
        if (!GetPackagedIconCanonicalIdentity(canonical[index],
                                               &candidateIdentity) ||
            candidateIdentity.uid != targetIdentity.uid ||
            candidateIdentity.packageFamily != targetIdentity.packageFamily ||
            candidateIdentity.packageRelativePath !=
                targetIdentity.packageRelativePath) {
            continue;
        }
        matches++;
        matchedIndex = index;
    }

    if (candidateCount) *candidateCount = matches;
    if (matches != 1) {
        return false;
    }
    if (canonicalIndex) *canonicalIndex = matchedIndex;
    return true;
}

struct ParsedPackageVersion {
    std::array<unsigned long long, 4> components{};
    bool valid = false;
};

ParsedPackageVersion ParsePackageVersionFromKey(
    const std::wstring& key
) {
    ParsedPackageVersion result;
    constexpr wchar_t marker[] = L"\\windowsapps\\";
    const std::wstring lower = ToLower(NormalizeSlashes(key));
    const std::size_t markerAt = lower.find(marker);
    if (markerAt == std::wstring::npos) return result;
    const std::size_t packageStart = markerAt + ARRAYSIZE(marker) - 1;
    const std::size_t packageEnd = lower.find(L'\\', packageStart);
    if (packageEnd == std::wstring::npos) return result;
    const std::wstring packageName = lower.substr(
        packageStart, packageEnd - packageStart);
    const std::size_t firstSeparator = packageName.find(L'_');
    if (firstSeparator == std::wstring::npos) return result;
    const std::size_t secondSeparator = packageName.find(L'_', firstSeparator + 1);
    if (secondSeparator == std::wstring::npos) return result;
    const std::wstring version = packageName.substr(
        firstSeparator + 1, secondSeparator - firstSeparator - 1);
    std::size_t start = 0;
    unsigned int component = 0;
    while (start <= version.size() && component < result.components.size()) {
        const std::size_t dot = version.find(L'.', start);
        const std::wstring field = version.substr(
            start, dot == std::wstring::npos ? std::wstring::npos : dot - start);
        if (field.empty() || !std::all_of(field.begin(), field.end(),
                [](wchar_t c) { return c >= L'0' && c <= L'9'; })) {
            return ParsedPackageVersion{};
        }
        try {
            result.components[component++] = std::stoull(field);
        } catch (...) {
            return ParsedPackageVersion{};
        }
        if (dot == std::wstring::npos) break;
        start = dot + 1;
    }
    result.valid = component == result.components.size();
    return result;
}

int ComparePackageVersions(
    const ParsedPackageVersion& left,
    const ParsedPackageVersion& right
) {
    for (std::size_t i = 0; i < left.components.size(); i++) {
        if (left.components[i] < right.components[i]) return -1;
        if (left.components[i] > right.components[i]) return 1;
    }
    return 0;
}

bool GetPackagePathIdentity(
    const std::wstring& executablePath,
    std::wstring* packageFamily,
    std::wstring* executableRelativePath
) {
    if (packageFamily) packageFamily->clear();
    if (executableRelativePath) executableRelativePath->clear();
    const std::wstring path = ToLower(NormalizeSlashes(executablePath));
    constexpr wchar_t marker[] = L"\\windowsapps\\";
    const std::size_t markerAt = path.find(marker);
    if (markerAt == std::wstring::npos) return false;
    const std::size_t packageStart = markerAt + ARRAYSIZE(marker) - 1;
    const std::size_t packageEnd = path.find(L'\\', packageStart);
    if (packageEnd == std::wstring::npos || packageEnd + 1 >= path.size()) {
        return false;
    }
    const std::wstring family = BuildPackageFamilyKey(path);
    if (family.empty()) return false;
    if (packageFamily) *packageFamily = family;
    if (executableRelativePath) {
        *executableRelativePath = path.substr(packageEnd + 1);
    }
    return true;
}

bool FindUniquePriorPackagedVersion(
    const std::vector<std::wstring>& canonical,
    const std::wstring& targetKey,
    std::size_t* canonicalIndex,
    std::wstring* priorKey,
    unsigned int* matchingEntries
) {
    if (canonicalIndex) *canonicalIndex = 0;
    if (priorKey) priorKey->clear();
    if (matchingEntries) *matchingEntries = 0;

    PackagedIconCanonicalIdentity targetIdentity;
    const ParsedPackageVersion targetVersion =
        ParsePackageVersionFromKey(targetKey);
    if (!targetVersion.valid ||
        !GetPackagedIconCanonicalIdentity(targetKey, &targetIdentity)) {
        Wh_Log(L"TRAYKEEPER_UPDATE_ALIAS_RESOLUTION outcome=not-applicable key=\"%s\" reason=target-not-versioned-packaged-identity",
               targetKey.c_str());
        return false;
    }

    ParsedPackageVersion bestVersion;
    unsigned int bestCount = 0;
    std::size_t bestIndex = 0;
    std::wstring bestKey;
    unsigned int totalMatches = 0;
    for (std::size_t index = 0; index < canonical.size(); index++) {
        PackagedIconCanonicalIdentity candidateIdentity;
        if (!GetPackagedIconCanonicalIdentity(canonical[index],
                                               &candidateIdentity) ||
            candidateIdentity.uid != targetIdentity.uid ||
            candidateIdentity.packageFamily != targetIdentity.packageFamily ||
            candidateIdentity.packageRelativePath !=
                targetIdentity.packageRelativePath) {
            continue;
        }
        const ParsedPackageVersion candidateVersion =
            ParsePackageVersionFromKey(canonical[index]);
        if (!candidateVersion.valid ||
            ComparePackageVersions(candidateVersion, targetVersion) >= 0) {
            continue;
        }
        totalMatches++;
        const int comparison = bestVersion.valid
            ? ComparePackageVersions(candidateVersion, bestVersion)
            : 1;
        if (comparison > 0) {
            bestVersion = candidateVersion;
            bestIndex = index;
            bestKey = canonical[index];
            bestCount = 1;
        } else if (comparison == 0) {
            bestCount++;
        }
    }

    if (matchingEntries) *matchingEntries = totalMatches;
    if (bestCount != 1 || bestKey.empty()) {
        Wh_Log(L"TRAYKEEPER_UPDATE_ALIAS_RESOLUTION outcome=%s key=\"%s\" matchingEntries=%u latestVersionTies=%u action=reject",
               totalMatches ? L"ambiguous" : L"no-prior-version",
               targetKey.c_str(), totalMatches, bestCount);
        return false;
    }
    if (canonicalIndex) *canonicalIndex = bestIndex;
    if (priorKey) *priorKey = bestKey;
    Wh_Log(L"TRAYKEEPER_UPDATE_ALIAS_RESOLUTION outcome=unique-prior key=\"%s\" priorKey=\"%s\" canonicalIndex=%llu matchingEntries=%u",
           targetKey.c_str(), bestKey.c_str(),
           static_cast<unsigned long long>(bestIndex), totalMatches);
    return true;
}

// Phase 2 shadow resolver. This subsystem is deliberately read-only: it never
// writes either V1 value and its result is not consumed by ordering code.
bool IsUuidText(const std::wstring& value) {
    if (value.size() != 36) return false;
    for (std::size_t i = 0; i < value.size(); i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != L'-') return false;
        } else if (!((value[i] >= L'0' && value[i] <= L'9') ||
                     (value[i] >= L'a' && value[i] <= L'f'))) {
            return false;
        }
    }
    return true;
}

std::wstring NormalizeIdentityEvidence(const std::wstring& kind,
                                       const std::wstring& value) {
    if (kind == L"uid") return value;
    return ToLower(NormalizeSlashes(value));
}

std::wstring EscapeIdentityField(const std::wstring& value) {
    std::wstring result;
    for (wchar_t c : value) {
        if (c == L'\\') result += L"\\\\";
        else if (c == L'\t') result += L"\\t";
        else if (c == L'\r') result += L"\\r";
        else if (c == L'\n') result += L"\\n";
        else result += c;
    }
    return result;
}

bool SplitIdentityFields(const std::wstring& line,
                         std::vector<std::wstring>* fields) {
    if (!fields) return false;
    fields->clear();
    std::wstring field;
    bool escaped = false;
    for (wchar_t c : line) {
        if (c == L'\r' || c == L'\0' || (c < 0x20 && c != L'\t'))
            return false;
        if (escaped) {
            field += L'\\';
            field += c;
            escaped = false;
        } else if (c == L'\\') {
            escaped = true;
        } else if (c == L'\t') {
            fields->push_back(field);
            field.clear();
        } else {
            field += c;
        }
    }
    if (escaped) return false;
    fields->push_back(field);
    for (std::wstring& item : *fields) {
        std::wstring decoded;
        for (std::size_t i = 0; i < item.size(); i++) {
            if (item[i] != L'\\') {
                decoded += item[i];
                continue;
            }
            if (++i >= item.size()) return false;
            switch (item[i]) {
                case L'\\': decoded += L'\\'; break;
                case L't': decoded += L'\t'; break;
                case L'r': decoded += L'\r'; break;
                case L'n': decoded += L'\n'; break;
                default: return false;
            }
        }
        item = std::move(decoded);
    }
    return true;
}

std::wstring JoinIdentityFields(const std::vector<std::wstring>& fields) {
    std::wstring line;
    for (std::size_t i = 0; i < fields.size(); i++) {
        if (i) line += L'\t';
        line += EscapeIdentityField(fields[i]);
    }
    return line;
}

std::wstring EncodeOptionalIdentityField(const std::wstring& value) {
    return value.empty() ? L"0:" : L"1:" + value;
}

bool DecodeOptionalIdentityField(const std::wstring& encoded,
                                 std::wstring* value) {
    if (!value) return false;
    if (encoded == L"0:") {
        value->clear();
        return true;
    }
    if (encoded.size() >= 2 && encoded.compare(0, 2, L"1:") == 0) {
        *value = encoded.substr(2);
        return !value->empty();
    }
    return false;
}

bool IsSupportedSchema(unsigned int value) { return value == 1; }

bool IsKnownAliasKind(const std::wstring& kind) {
    static const wchar_t* const kinds[] = {
        L"packageFamily", L"appUserModelId", L"publisherProduct",
        L"executablePath", L"uid", L"uidPath", L"iconGuid", L"processImage",
        L"tooltip", L"iconFingerprint", L"legacyKey", L"windowsIdentity"};
    for (const wchar_t* known : kinds) if (kind == known) return true;
    return false;
}

std::wstring SerializeIdentityStateV1(const IdentityStateV1& state) {
    std::wstring out = std::wstring(kIdentityStateV1Header) + L"\n";
    for (const ApplicationRecord& app : state.applications) {
        out += JoinIdentityFields({L"A", app.applicationId,
                                   app.identityKind, app.identityValue});
        out += L'\n';
    }
    for (const IconRecord& icon : state.icons) {
        out += JoinIdentityFields({L"I", icon.iconId,
                                   EncodeOptionalIdentityField(icon.applicationId),
                                   icon.state,
                                   EncodeOptionalIdentityField(icon.legacyKey)});
        out += L'\n';
        for (const AliasRecord& alias : icon.aliases) {
            out += JoinIdentityFields({L"L", icon.iconId, alias.scope,
                                       alias.kind, alias.value, alias.evidence,
                                       std::to_wstring(alias.firstSeenSchema),
                                       std::to_wstring(alias.lastSeenSchema)});
            out += L'\n';
        }
    }
    return out;
}

std::wstring SerializeIdentityOrderV1(
    const std::vector<IdentityOrderEntry>& order) {
    std::wstring out = std::wstring(kIdentityOrderV1Header) + L"\n";
    for (const IdentityOrderEntry& entry : order) {
        if (entry.legacyPlaceholder) {
            out += JoinIdentityFields({L"L", entry.iconId, entry.legacyKey});
        } else {
            out += JoinIdentityFields({L"I", entry.iconId});
        }
        out += L'\n';
    }
    return out;
}

bool ParseIdentityStateV1(const std::wstring& serialized,
                          IdentityStateV1* result) {
    if (!result) return false;
    IdentityStateV1 parsed;
    const std::wstring prefix = std::wstring(kIdentityStateV1Header) + L"\n";
    if (serialized.compare(0, prefix.size(), prefix) != 0) return false;
    std::size_t pos = prefix.size();
    std::vector<AliasRecord> aliases;
    while (pos < serialized.size()) {
        std::size_t end = serialized.find(L'\n', pos);
        if (end == std::wstring::npos) end = serialized.size();
        const std::wstring line = serialized.substr(pos, end - pos);
        pos = end + (end < serialized.size() ? 1 : 0);
        if (line.empty()) return false;
        std::vector<std::wstring> f;
        if (!SplitIdentityFields(line, &f) || f.empty()) return false;
        if (f[0] == L"A") {
            if (f.size() != 4 || !IsUuidText(f[1]) || f[2].empty() ||
                (f[2] != L"packageFamily" && f[2] != L"appUserModelId" &&
                 f[2] != L"publisherProduct" && f[2] != L"unknown") ||
                (f[2] == L"unknown" ? !f[3].empty() : f[3].empty())) return false;
            for (const auto& old : parsed.applications)
                if (ToLower(old.applicationId) == ToLower(f[1])) return false;
            parsed.applications.push_back({f[1], f[2], f[3]});
        } else if (f[0] == L"I") {
            std::wstring applicationId, legacyKey;
            if (f.size() != 5 || !IsUuidText(f[1]) ||
                !DecodeOptionalIdentityField(f[2], &applicationId) ||
                (!applicationId.empty() && !IsUuidText(applicationId)) ||
                !DecodeOptionalIdentityField(f[4], &legacyKey) ||
                (f[3] != L"active" && f[3] != L"unresolvedLegacy" &&
                 f[3] != L"retired")) return false;
            for (const auto& old : parsed.icons)
                if (ToLower(old.iconId) == ToLower(f[1])) return false;
            IconRecord icon;
            icon.iconId = f[1];
            icon.applicationId = applicationId;
            icon.state = f[3];
            icon.legacyKey = legacyKey;
            parsed.icons.push_back(std::move(icon));
        } else if (f[0] == L"L") {
            if (f.size() != 8 || !IsUuidText(f[1]) ||
                (f[2] != L"application" && f[2] != L"icon") ||
                !IsKnownAliasKind(f[3]) || f[4].empty() ||
                (f[5] != L"observed" && f[5] != L"corroborated" &&
                 f[5] != L"userConfirmed") || f[6] != L"1" || f[7] != L"1") return false;
            AliasRecord a{f[1], f[2], f[3], f[4], f[5], 1, 1};
            aliases.push_back(std::move(a));
        } else {
            return false;
        }
    }
    for (AliasRecord& alias : aliases) {
        auto icon = std::find_if(parsed.icons.begin(), parsed.icons.end(),
            [&](const IconRecord& candidate) {
                return candidate.iconId == alias.iconId;
            });
        if (icon == parsed.icons.end() ||
            (alias.scope == L"application" && icon->applicationId.empty())) return false;
        icon->aliases.push_back(std::move(alias));
    }
    for (const IconRecord& icon : parsed.icons) {
        if (!icon.applicationId.empty() && std::none_of(
                parsed.applications.begin(), parsed.applications.end(),
                [&](const ApplicationRecord& app) {
                    return app.applicationId == icon.applicationId;
                })) return false;
    }
    parsed.valid = true;
    *result = std::move(parsed);
    return true;
}

bool ParseIdentityOrderV1(const std::wstring& serialized,
                          const IdentityStateV1& state,
                          std::vector<IdentityOrderEntry>* result) {
    if (!result || !state.valid) return false;
    std::vector<IdentityOrderEntry> parsed;
    const std::wstring prefix = std::wstring(kIdentityOrderV1Header) + L"\n";
    if (serialized.compare(0, prefix.size(), prefix) != 0) return false;
    std::size_t pos = prefix.size();
    while (pos < serialized.size()) {
        std::size_t end = serialized.find(L'\n', pos);
        if (end == std::wstring::npos) end = serialized.size();
        const std::wstring line = serialized.substr(pos, end - pos);
        pos = end + (end < serialized.size() ? 1 : 0);
        std::vector<std::wstring> f;
        if (line.empty() || !SplitIdentityFields(line, &f)) return false;
        if (f.size() == 2 && f[0] == L"I" && IsUuidText(f[1])) {
            if (std::none_of(state.icons.begin(), state.icons.end(),
                [&](const IconRecord& icon) { return ToLower(icon.iconId) == ToLower(f[1]); }))
                return false;
            for (const auto& old : parsed)
                if (old.iconId == f[1]) return false;
            parsed.push_back({f[1], L"", false});
        } else if (f.size() == 3 && f[0] == L"L" && IsUuidText(f[1]) && !f[2].empty()) {
            if (std::any_of(state.icons.begin(), state.icons.end(),
                    [&](const IconRecord& icon) { return icon.iconId == f[1]; })) return false;
            for (const auto& old : parsed)
                if (old.iconId == f[1]) return false;
            parsed.push_back({f[1], f[2], true});
        } else {
            return false;
        }
    }
    *result = std::move(parsed);
    return true;
}

bool ReadWindhawkString(const wchar_t* name, std::wstring* value) {
    if (!name || !value) return false;
    std::vector<wchar_t> buffer(kMaximumIdentityStoreChars, L'\0');
    const std::size_t length = Wh_GetStringValue(name, buffer.data(), buffer.size());
    if (!length || length >= buffer.size()) return false;
    value->assign(buffer.data(), length);
    return true;
}

std::wstring EvidenceHash(const std::wstring& value) {
    std::uint64_t hash = 1469598103934665603ULL;
    for (wchar_t c : value) {
        hash ^= static_cast<std::uint16_t>(c);
        hash *= 1099511628211ULL;
    }
    wchar_t text[17]{};
    swprintf_s(text, L"%016llx", static_cast<unsigned long long>(hash));
    return text;
}

bool ContainsString(const std::vector<std::wstring>& values,
                    const std::wstring& value) {
    return std::find(values.begin(), values.end(), value) != values.end();
}

std::vector<IdentityEvidence> CollectIdentityEvidence(std::uint64_t windowsIdentity) {
    std::vector<IdentityEvidence> evidence;
    if (!windowsIdentity) return evidence;
    const std::wstring subkey = MakeTrayEntrySubkey(windowsIdentity);
    const std::wstring path = QueryStringValue(subkey, L"ExecutablePath");
    if (!path.empty()) {
        evidence.push_back({L"executablePath", path, false});
        const std::wstring package = BuildPackageFamilyKey(path);
        if (!package.empty()) evidence.push_back({L"packageFamily", package.substr(15), false});
        const std::wstring image = path;
        evidence.push_back({L"processImage", image, true});
    }
    DWORD uid = 0;
    if (QueryDwordValue(subkey, L"UID", &uid))
        evidence.push_back({L"uid", std::to_wstring(uid), true});
    std::wstring guid;
    if (QueryIconGuid(subkey, &guid)) evidence.push_back({L"iconGuid", guid, true});
    const std::wstring appUserModelId = QueryStringValue(subkey, L"AppUserModelID");
    if (!appUserModelId.empty()) evidence.push_back({L"appUserModelId", appUserModelId, false});
    // Runtime identity is explicitly ephemeral and is never compared with V1 aliases.
    evidence.push_back({L"windowsIdentity", std::to_wstring(windowsIdentity), true});
    return evidence;
}

IdentityResolverResult ResolveIdentityV1(const IdentityStateV1& state,
                                         const std::vector<IdentityEvidence>& evidence) {
    IdentityResolverResult result;
    if (!state.valid) {
        result.reason = L"identity-state-unavailable-or-invalid";
        return result;
    }
    std::vector<std::vector<std::wstring>> perEvidenceCandidates;
    for (const IdentityEvidence& item : evidence) {
        if (item.kind == L"windowsIdentity") continue;
        std::vector<std::wstring> matches;
        for (const IconRecord& icon : state.icons) {
            if (icon.state == L"retired") continue;
            for (const AliasRecord& alias : icon.aliases) {
                if (alias.scope != L"icon" || alias.kind != item.kind) continue;
                if (NormalizeIdentityEvidence(item.kind, alias.value) ==
                    NormalizeIdentityEvidence(item.kind, item.value))
                    matches.push_back(icon.iconId);
            }
        }
        std::sort(matches.begin(), matches.end());
        matches.erase(std::unique(matches.begin(), matches.end()), matches.end());
        if (!matches.empty()) {
            perEvidenceCandidates.push_back(matches);
            if (!ContainsString(result.supportingEvidence, item.kind))
                result.supportingEvidence.push_back(item.kind);
        }
    }
    // App-scoped evidence can narrow candidates but cannot identify an icon alone.
    std::vector<std::wstring> appCandidates;
    std::vector<std::wstring> appEvidenceKinds;
    for (const IdentityEvidence& item : evidence) {
        for (const ApplicationRecord& app : state.applications) {
            if (app.identityKind != item.kind || app.identityValue.empty()) continue;
            if (NormalizeIdentityEvidence(item.kind, app.identityValue) ==
                NormalizeIdentityEvidence(item.kind, item.value))
            {
                appCandidates.push_back(app.applicationId);
            if (!ContainsString(appEvidenceKinds, item.kind))
                appEvidenceKinds.push_back(item.kind);
            }
        }
        for (const IconRecord& icon : state.icons) {
            if (icon.state == L"retired" || icon.applicationId.empty()) continue;
            for (const AliasRecord& alias : icon.aliases) {
                if (alias.scope == L"application" && alias.kind == item.kind &&
                    NormalizeIdentityEvidence(item.kind, alias.value) ==
                        NormalizeIdentityEvidence(item.kind, item.value))
                {
                    appCandidates.push_back(icon.applicationId);
                    if (!ContainsString(appEvidenceKinds, item.kind))
                        appEvidenceKinds.push_back(item.kind);
                }
            }
        }
    }
    std::sort(appCandidates.begin(), appCandidates.end());
    appCandidates.erase(std::unique(appCandidates.begin(), appCandidates.end()), appCandidates.end());
    if (perEvidenceCandidates.empty()) {
        if (!appCandidates.empty()) {
            for (const IconRecord& icon : state.icons)
                if (icon.state != L"retired" &&
                    ContainsString(appCandidates, icon.applicationId))
                    result.candidateIconIds.push_back(icon.iconId);
            result.supportingEvidence = appEvidenceKinds;
            result.outcome = result.candidateIconIds.size() > 1
                ? IdentityResolverOutcome::Ambiguous : IdentityResolverOutcome::NoMatch;
            result.reason = result.candidateIconIds.size() > 1
                ? L"application-evidence-does-not-distinguish-icons"
                : L"application-evidence-alone-is-insufficient";
        } else result.reason = L"no-persistent-icon-alias-matched";
        return result;
    }
    std::vector<std::wstring> unionCandidates;
    for (const auto& group : perEvidenceCandidates)
        for (const auto& id : group)
            if (!ContainsString(unionCandidates, id)) unionCandidates.push_back(id);
    std::sort(unionCandidates.begin(), unionCandidates.end());
    bool disjoint = false;
    for (std::size_t i = 0; i < perEvidenceCandidates.size(); i++) {
        for (std::size_t j = i + 1; j < perEvidenceCandidates.size(); j++) {
            bool overlap = false;
            for (const auto& id : perEvidenceCandidates[i])
                if (ContainsString(perEvidenceCandidates[j], id)) overlap = true;
            if (!overlap) disjoint = true;
        }
    }
    std::vector<std::wstring> intersection = perEvidenceCandidates.front();
    for (std::size_t i = 1; i < perEvidenceCandidates.size(); i++) {
        intersection.erase(std::remove_if(intersection.begin(), intersection.end(),
            [&](const std::wstring& id) {
                return !ContainsString(perEvidenceCandidates[i], id);
            }), intersection.end());
    }
    result.candidateIconIds = unionCandidates;
    if (disjoint) {
        result.outcome = IdentityResolverOutcome::Conflict;
        result.reason = L"matching-evidence-points-to-different-icons";
        result.conflictingEvidence = result.supportingEvidence;
    } else if (intersection.empty()) {
        result.outcome = IdentityResolverOutcome::Conflict;
        result.reason = L"matching-evidence-has-no-common-icon";
        result.conflictingEvidence = result.supportingEvidence;
    } else {
        std::vector<std::wstring> appScopedIntersection;
        if (!appCandidates.empty()) {
            for (const std::wstring& id : intersection) {
                auto icon = std::find_if(state.icons.begin(), state.icons.end(),
                    [&](const IconRecord& candidate) {
                        return candidate.iconId == id && candidate.state != L"retired";
                    });
                if (icon != state.icons.end() &&
                    ContainsString(appCandidates, icon->applicationId))
                    appScopedIntersection.push_back(id);
            }
            if (appScopedIntersection.empty()) {
                result.outcome = IdentityResolverOutcome::Conflict;
                result.reason = L"application-evidence-conflicts-with-icon-alias";
                result.conflictingEvidence = result.supportingEvidence;
                result.conflictingEvidence.insert(result.conflictingEvidence.end(),
                    appEvidenceKinds.begin(), appEvidenceKinds.end());
                return result;
            }
            intersection = std::move(appScopedIntersection);
            // Report only app-level evidence that actually retained the
            // selected IconId after intersection with its owning application.
            for (const IdentityEvidence& item : evidence) {
                bool supportsSelectedApp = false;
                for (const ApplicationRecord& app : state.applications) {
                    if (app.identityKind == item.kind && !app.identityValue.empty() &&
                        NormalizeIdentityEvidence(item.kind, app.identityValue) ==
                            NormalizeIdentityEvidence(item.kind, item.value)) {
                        auto selected = std::find_if(state.icons.begin(), state.icons.end(),
                            [&](const IconRecord& candidate) {
                                return candidate.iconId == intersection.front();
                            });
                        if (selected != state.icons.end() &&
                            selected->applicationId == app.applicationId)
                            supportsSelectedApp = true;
                    }
                }
                for (const IconRecord& candidate : state.icons) {
                    if (candidate.iconId != intersection.front() ||
                        candidate.applicationId.empty()) continue;
                    for (const AliasRecord& alias : candidate.aliases)
                        if (alias.scope == L"application" && alias.kind == item.kind &&
                            NormalizeIdentityEvidence(item.kind, alias.value) ==
                                NormalizeIdentityEvidence(item.kind, item.value))
                            supportsSelectedApp = true;
                }
                if (supportsSelectedApp &&
                    !ContainsString(result.supportingEvidence, item.kind))
                    result.supportingEvidence.push_back(item.kind);
            }
        }
    }
    if (result.outcome == IdentityResolverOutcome::Conflict) {
        return result;
    } else if (intersection.size() > 1) {
        result.outcome = IdentityResolverOutcome::Ambiguous;
        result.reason = L"alias-matches-multiple-icon-records";
    } else {
        const std::wstring& matchedId = intersection.front();
        auto matchedIcon = std::find_if(state.icons.begin(), state.icons.end(),
            [&](const IconRecord& icon) { return icon.iconId == matchedId; });
        if (matchedIcon == state.icons.end() || matchedIcon->state == L"retired") {
            result.outcome = IdentityResolverOutcome::NoMatch;
            result.reason = L"retired-or-missing-icon-record";
            return result;
        }
        if (matchedIcon->state == L"unresolvedLegacy") {
            result.outcome = IdentityResolverOutcome::NoMatch;
            result.reason = L"unresolved-legacy-record-not-confirmed";
            return result;
        }
        bool userConfirmed = false;
        for (const IconRecord& icon : state.icons) {
            if (icon.iconId != matchedId) continue;
            for (const AliasRecord& alias : icon.aliases) {
                if (alias.evidence != L"userConfirmed") continue;
                for (const IdentityEvidence& observed : evidence)
                    if (observed.kind == alias.kind &&
                        NormalizeIdentityEvidence(alias.kind, observed.value) ==
                            NormalizeIdentityEvidence(alias.kind, alias.value))
                        userConfirmed = true;
            }
        }
        bool iconDiscriminator = false;
        for (const auto& kind : result.supportingEvidence)
            if (kind == L"uid" || kind == L"iconGuid" ||
                kind == L"iconFingerprint" || kind == L"tooltip")
                iconDiscriminator = true;
        if (!userConfirmed &&
            (result.supportingEvidence.size() < 2 || !iconDiscriminator)) {
            result.outcome = IdentityResolverOutcome::NoMatch;
            result.reason = L"insufficient-independent-icon-evidence";
        } else {
            result.candidateIconIds = intersection;
            result.outcome = IdentityResolverOutcome::UniqueMatch;
            result.reason = userConfirmed ? L"user-confirmed-icon-alias"
                                          : L"corroborated-icon-alias-match";
        }
    }
    return result;
}

bool RunIdentityV1SelfTests() {
    try {
        const std::wstring appId = L"01234567-89ab-cdef-0123-456789abcdef";
        const std::wstring iconId = L"11234567-89ab-cdef-0123-456789abcdef";
        const std::wstring placeholderId = L"21234567-89ab-cdef-0123-456789abcdef";
        IdentityStateV1 active;
        active.valid = true;
        active.applications.push_back({appId, L"packageFamily", L"contoso_package"});
        IconRecord icon;
        icon.iconId = iconId;
        icon.applicationId = appId;
        icon.state = L"active";
        icon.legacyKey = L"-";
        icon.aliases.push_back({iconId, L"icon", L"uid", L"42", L"observed", 1, 1});
        icon.aliases.push_back({iconId, L"icon", L"tooltip",
                                L"tab\tbackslash\\carriage\rnewline\n",
                                L"corroborated", 1, 1});
        active.icons.push_back(icon);

        const std::wstring encodedState = SerializeIdentityStateV1(active);
        IdentityStateV1 parsedState;
        if (!ParseIdentityStateV1(encodedState, &parsedState) ||
            SerializeIdentityStateV1(parsedState) != encodedState)
            return false;

        std::vector<IdentityOrderEntry> order = {
            {iconId, L"", false},
            {placeholderId, L"legacy\t\\key\r\n", true}};
        const std::wstring encodedOrder = SerializeIdentityOrderV1(order);
        std::vector<IdentityOrderEntry> parsedOrder;
        if (!ParseIdentityOrderV1(encodedOrder, parsedState, &parsedOrder) ||
            SerializeIdentityOrderV1(parsedOrder) != encodedOrder)
            return false;

        std::vector<IdentityOrderEntry> preservedOrder = parsedOrder;
        const std::wstring duplicatePlaceholder =
            std::wstring(kIdentityOrderV1Header) + L"\nI\t" + iconId +
            L"\nL\t" + iconId + L"\tlegacy\n";
        if (ParseIdentityOrderV1(duplicatePlaceholder, parsedState, &parsedOrder) ||
            SerializeIdentityOrderV1(parsedOrder) != SerializeIdentityOrderV1(preservedOrder))
            return false;

        std::wstring rawCr = encodedState;
        std::size_t row = rawCr.find(L'\n') + 1;
        for (int i = 0; i < 2; i++) row = rawCr.find(L'\n', row) + 1;
        const std::size_t aliasEnd = rawCr.find(L'\n', row);
        if (aliasEnd == std::wstring::npos) return false;
        rawCr.insert(aliasEnd, 1, L'\r');
        if (ParseIdentityStateV1(rawCr, &parsedState) ||
            SerializeIdentityStateV1(parsedState) != encodedState)
            return false;
        if (IsUuidText(L"ABCDEFAB-CDEF-ABCD-EFAB-CDEFABCDEFAB")) return false;

        const std::wstring oldPackagedKey =
            L"uid:1|path:{6d809377-6af0-444b-8957-a3773f02200e}"
            L"\\windowsapps\\contoso.flyout_2.16.1.0_x64__publisher"
            L"\\app\\flyout.exe";
        const std::wstring updatedPackagedKey =
            L"uid:1|path:{6d809377-6af0-444b-8957-a3773f02200e}"
            L"\\windowsapps\\contoso.flyout_2.17.0.0_x64__publisher"
            L"\\app\\flyout.exe";
        std::size_t packagedAliasIndex = 0;
        unsigned int packagedAliasCandidates = 0;
        if (!FindUniqueCanonicalPackagedAlias(
                {oldPackagedKey}, updatedPackagedKey,
                &packagedAliasIndex, &packagedAliasCandidates) ||
            packagedAliasIndex != 0 || packagedAliasCandidates != 1) {
            return false;
        }
        const std::wstring otherPackageKey =
            L"uid:1|path:{6d809377-6af0-444b-8957-a3773f02200e}"
            L"\\windowsapps\\other.app_2.17.0.0_x64__publisher"
            L"\\app\\flyout.exe";
        if (FindUniqueCanonicalPackagedAlias(
                {otherPackageKey}, updatedPackagedKey,
                &packagedAliasIndex, &packagedAliasCandidates) ||
            packagedAliasCandidates != 0) {
            return false;
        }
        const std::wstring otherUidKey =
            L"uid:2|path:{6d809377-6af0-444b-8957-a3773f02200e}"
            L"\\windowsapps\\contoso.flyout_2.16.1.0_x64__publisher"
            L"\\app\\flyout.exe";
        const std::wstring otherExecutableKey =
            L"uid:1|path:{6d809377-6af0-444b-8957-a3773f02200e}"
            L"\\windowsapps\\contoso.flyout_2.16.1.0_x64__publisher"
            L"\\app\\other.exe";
        if (FindUniqueCanonicalPackagedAlias(
                {otherUidKey}, updatedPackagedKey,
                &packagedAliasIndex, &packagedAliasCandidates) ||
            packagedAliasCandidates != 0 ||
            FindUniqueCanonicalPackagedAlias(
                {otherExecutableKey}, updatedPackagedKey,
                &packagedAliasIndex, &packagedAliasCandidates) ||
            packagedAliasCandidates != 0) {
            return false;
        }
        if (FindUniqueCanonicalPackagedAlias(
                {oldPackagedKey, oldPackagedKey}, updatedPackagedKey,
                &packagedAliasIndex, &packagedAliasCandidates) ||
            packagedAliasCandidates != 2) {
            return false;
        }

        const std::vector<IdentityEvidence> uidOnly = {{L"uid", L"42", true}};
        if (ResolveIdentityV1(active, uidOnly).outcome != IdentityResolverOutcome::NoMatch)
            return false;
        const std::vector<IdentityEvidence> corroborated = {
            {L"uid", L"42", true}, {L"packageFamily", L"contoso_package", false}};
        const auto activeMatch = ResolveIdentityV1(active, corroborated);
        if (activeMatch.outcome != IdentityResolverOutcome::UniqueMatch ||
            !ContainsString(activeMatch.supportingEvidence, L"packageFamily"))
            return false;

        IdentityStateV1 retired;
        retired.valid = true;
        retired.applications = active.applications;
        IconRecord retiredIcon = icon;
        retiredIcon.iconId = L"31234567-89ab-cdef-0123-456789abcdef";
        retiredIcon.state = L"retired";
        for (AliasRecord& alias : retiredIcon.aliases) alias.iconId = retiredIcon.iconId;
        retired.icons.push_back(retiredIcon);
        if (ResolveIdentityV1(retired, corroborated).outcome == IdentityResolverOutcome::UniqueMatch)
            return false;

        IdentityStateV1 unresolved;
        unresolved.valid = true;
        unresolved.applications = active.applications;
        IconRecord unresolvedIcon = icon;
        unresolvedIcon.iconId = L"41234567-89ab-cdef-0123-456789abcdef";
        unresolvedIcon.state = L"unresolvedLegacy";
        for (AliasRecord& alias : unresolvedIcon.aliases) alias.iconId = unresolvedIcon.iconId;
        unresolved.icons.push_back(unresolvedIcon);
        if (ResolveIdentityV1(unresolved, corroborated).outcome == IdentityResolverOutcome::UniqueMatch)
            return false;
        return true;
    } catch (...) {
        return false;
    }
}

const wchar_t* ResolverOutcomeName(IdentityResolverOutcome outcome) {
    switch (outcome) {
        case IdentityResolverOutcome::UniqueMatch: return L"UniqueMatch";
        case IdentityResolverOutcome::NoMatch: return L"NoMatch";
        case IdentityResolverOutcome::Ambiguous: return L"Ambiguous";
        case IdentityResolverOutcome::Conflict: return L"Conflict";
    }
    return L"NoMatch";
}

bool GenerateIdentityUuid(const IdentityStateV1& state, std::wstring* value) {
    if (!value) return false;
    for (unsigned int attempt = 0; attempt < 8; attempt++) {
        GUID guid{};
        if (FAILED(CoCreateGuid(&guid))) return false;
        wchar_t buffer[40]{};
        if (StringFromGUID2(guid, buffer, ARRAYSIZE(buffer)) == 0) return false;
        std::wstring candidate = ToLower(buffer);
        if (candidate.size() != 38 || candidate.front() != L'{' ||
            candidate.back() != L'}') return false;
        candidate = candidate.substr(1, 36);
        if (!IsUuidText(candidate)) return false;
        bool used = false;
        for (const ApplicationRecord& app : state.applications)
            if (app.applicationId == candidate) used = true;
        for (const IconRecord& icon : state.icons)
            if (icon.iconId == candidate) used = true;
        if (!used) {
            *value = std::move(candidate);
            return true;
        }
    }
    return false;
}

bool IsApplicationEvidenceKind(const std::wstring& kind) {
    return kind == L"packageFamily" || kind == L"appUserModelId" ||
           kind == L"publisherProduct";
}

bool IsStrongIconEvidenceKind(const std::wstring& kind) {
    return kind == L"uid" || kind == L"iconGuid" ||
           kind == L"tooltip" || kind == L"iconFingerprint";
}

std::vector<std::wstring> FindApplicationIdsForEvidence(
    const IdentityStateV1& state,
    const std::vector<IdentityEvidence>& evidence
) {
    std::vector<std::wstring> ids;
    for (const IdentityEvidence& observed : evidence) {
        if (!IsApplicationEvidenceKind(observed.kind)) continue;
        const std::wstring normalized =
            NormalizeIdentityEvidence(observed.kind, observed.value);
        for (const ApplicationRecord& app : state.applications) {
            if (app.identityKind == observed.kind && !app.identityValue.empty() &&
                NormalizeIdentityEvidence(app.identityKind, app.identityValue) == normalized &&
                !ContainsString(ids, app.applicationId))
                ids.push_back(app.applicationId);
        }
        for (const IconRecord& icon : state.icons) {
            if (icon.state == L"retired" || icon.applicationId.empty()) continue;
            for (const AliasRecord& alias : icon.aliases) {
                if (alias.scope == L"application" && alias.kind == observed.kind &&
                    NormalizeIdentityEvidence(alias.kind, alias.value) == normalized &&
                    !ContainsString(ids, icon.applicationId))
                    ids.push_back(icon.applicationId);
            }
        }
    }
    std::sort(ids.begin(), ids.end());
    return ids;
}

std::vector<std::wstring> FindWindowsIdentityIconIds(
    const IdentityStateV1& state,
    std::uint64_t windowsIdentity
) {
    const std::wstring value = std::to_wstring(windowsIdentity);
    std::vector<std::wstring> ids;
    for (const IconRecord& icon : state.icons) {
        if (icon.state == L"retired") continue;
        for (const AliasRecord& alias : icon.aliases) {
            if (alias.scope == L"icon" && alias.kind == L"windowsIdentity" &&
                NormalizeIdentityEvidence(alias.kind, alias.value) == value) {
                if (!ContainsString(ids, icon.iconId)) ids.push_back(icon.iconId);
                break;
            }
        }
    }
    return ids;
}

bool HasStrongIconEvidence(const std::vector<IdentityEvidence>& evidence) {
    return std::any_of(evidence.begin(), evidence.end(),
        [](const IdentityEvidence& item) {
            return IsStrongIconEvidenceKind(item.kind) && !item.value.empty();
        });
}

bool HasDistinctCorroboratedNewIconEvidence(
    const IdentityStateV1& state,
    const std::wstring& applicationId,
    const std::vector<IdentityEvidence>& evidence
) {
    bool strongUnique = false;
    std::vector<std::wstring> independentValues;
    for (const IdentityEvidence& observed : evidence) {
        if (IsApplicationEvidenceKind(observed.kind) ||
            observed.kind == L"windowsIdentity" || observed.value.empty()) continue;
        const std::wstring normalized =
            NormalizeIdentityEvidence(observed.kind, observed.value);
        bool seenOnSibling = false;
        for (const IconRecord& icon : state.icons) {
            if (icon.applicationId != applicationId || icon.state == L"retired") continue;
            for (const AliasRecord& alias : icon.aliases) {
                if (alias.scope == L"icon" && alias.kind == observed.kind &&
                    NormalizeIdentityEvidence(alias.kind, alias.value) == normalized)
                    seenOnSibling = true;
            }
        }
        if (seenOnSibling) continue;
        if (IsStrongIconEvidenceKind(observed.kind)) strongUnique = true;
        if (!ContainsString(independentValues, normalized))
            independentValues.push_back(normalized);
    }
    return strongUnique && independentValues.size() >= 2;
}

void AddObservedIdentityAliases(
    IconRecord* icon,
    const std::vector<IdentityEvidence>& evidence,
    const std::wstring& legacyKey,
    bool corroborated
) {
    if (!icon) return;
    auto addAlias = [&](const std::wstring& scope, const std::wstring& kind,
                        const std::wstring& rawValue) {
        if (rawValue.empty()) return;
        const std::wstring value = NormalizeIdentityEvidence(kind, rawValue);
        auto existing = std::find_if(icon->aliases.begin(), icon->aliases.end(),
            [&](const AliasRecord& alias) {
                return alias.scope == scope && alias.kind == kind &&
                       NormalizeIdentityEvidence(alias.kind, alias.value) == value;
            });
        if (existing != icon->aliases.end()) {
            if (corroborated && existing->evidence == L"observed")
                existing->evidence = L"corroborated";
            return;
        }
        icon->aliases.push_back({icon->iconId, scope, kind, value,
                                 corroborated ? L"corroborated" : L"observed", 1, 1});
    };
    for (const IdentityEvidence& item : evidence) {
        if (item.kind == L"windowsIdentity") {
            addAlias(L"icon", L"windowsIdentity", item.value);
        } else if (IsApplicationEvidenceKind(item.kind)) {
            addAlias(L"application", item.kind, item.value);
        } else {
            addAlias(L"icon", item.kind, item.value);
        }
    }
    if (!legacyKey.empty()) {
        if (icon->legacyKey.empty()) icon->legacyKey = legacyKey;
        addAlias(L"icon", L"legacyKey", legacyKey);
    }
}

IdentityLearningResult LearnIdentityV1Observation(
    std::uint64_t windowsIdentity,
    const std::vector<IdentityEvidence>& evidence,
    const std::wstring& legacyKey
) {
    std::lock_guard<std::mutex> lock(g_identityV1Mutex);
    IdentityStateV1 state = g_identityStateV1;
    state.valid = true;
    IdentityLearningResult learning;
    const IdentityResolverResult resolution = ResolveIdentityV1(state, evidence);
    learning.resolverOutcome = resolution.outcome;
    learning.candidateIconIds = resolution.candidateIconIds;
    learning.supportingEvidence = resolution.supportingEvidence;
    learning.conflictingEvidence = resolution.conflictingEvidence;
    learning.reason = resolution.reason;
    learning.resolverReason = resolution.reason;

    const std::vector<std::wstring> appIds =
        FindApplicationIdsForEvidence(state, evidence);
    const std::vector<std::wstring> runtimeIconIds =
        FindWindowsIdentityIconIds(state, windowsIdentity);

    auto findIcon = [&](const std::wstring& iconId) {
        return std::find_if(state.icons.begin(), state.icons.end(),
            [&](const IconRecord& icon) { return icon.iconId == iconId; });
    };
    auto createUuid = [&](std::wstring* out) {
        return GenerateIdentityUuid(state, out);
    };
    auto makeUnresolved = [&](const std::wstring& appId,
                              const std::wstring& reason) {
        learning.decision = resolution.outcome == IdentityResolverOutcome::Conflict
            ? L"conflict" : (resolution.outcome == IdentityResolverOutcome::Ambiguous
                ? L"ambiguous" : L"unresolved");
        learning.reason = reason;
        learning.iconState = L"unresolvedLegacy";
        learning.applicationId = appId;
        if (runtimeIconIds.size() == 1) {
            auto old = findIcon(runtimeIconIds.front());
            if (old != state.icons.end()) {
                learning.iconId = old->iconId;
                learning.applicationId = old->applicationId;
                learning.iconState = old->state;
                if (old->state == L"unresolvedLegacy") return;
                if (learning.decision == L"unresolved") learning.decision = L"conflict";
                return;
            }
        }
        if (runtimeIconIds.size() > 1) {
            learning.decision = L"ambiguous";
            learning.reason = L"windows-identity-alias-matches-multiple-icons";
            learning.candidateIconIds = runtimeIconIds;
            return;
        }
        std::wstring iconId;
        if (!createUuid(&iconId)) {
            learning.reason += L";uuid-generation-failed";
            return;
        }
        IconRecord candidate;
        candidate.iconId = iconId;
        candidate.applicationId = appId;
        candidate.state = L"unresolvedLegacy";
        candidate.legacyKey = legacyKey;
        AddObservedIdentityAliases(&candidate, evidence, legacyKey, false);
        state.icons.push_back(std::move(candidate));
        learning.iconId = iconId;
        learning.createdIcon = true;
    };

    if (resolution.outcome == IdentityResolverOutcome::Conflict ||
        resolution.outcome == IdentityResolverOutcome::Ambiguous) {
        makeUnresolved(appIds.size() == 1 ? appIds.front() : L"",
                       resolution.reason.empty() ? L"resolver-not-unique" : resolution.reason);
        state.valid = true;
        g_identityStateV1 = std::move(state);
        return learning;
    }

    if (appIds.size() > 1) {
        learning.resolverOutcome = IdentityResolverOutcome::Ambiguous;
        learning.candidateIconIds = resolution.candidateIconIds;
        makeUnresolved(L"", L"application-evidence-matches-multiple-applications");
        learning.decision = L"ambiguous";
        state.valid = true;
        g_identityStateV1 = std::move(state);
        return learning;
    }

    if (resolution.outcome == IdentityResolverOutcome::UniqueMatch &&
        resolution.candidateIconIds.size() == 1) {
        learning.iconId = resolution.candidateIconIds.front();
        auto matched = findIcon(learning.iconId);
        if (matched != state.icons.end()) {
            learning.applicationId = matched->applicationId;
            if (appIds.size() == 1 && !matched->applicationId.empty() &&
                appIds.front() != matched->applicationId) {
                learning.resolverOutcome = IdentityResolverOutcome::Conflict;
                learning.conflictingEvidence = resolution.supportingEvidence;
                makeUnresolved(L"", L"application-evidence-conflicts-with-icon-match");
                learning.decision = L"conflict";
            } else if (runtimeIconIds.size() == 1 &&
                       runtimeIconIds.front() != matched->iconId) {
                learning.resolverOutcome = IdentityResolverOutcome::Conflict;
                learning.conflictingEvidence = resolution.supportingEvidence;
                makeUnresolved(L"", L"windows-identity-alias-conflicts-with-icon-match");
                learning.decision = L"conflict";
            } else {
                AddObservedIdentityAliases(&*matched, evidence, legacyKey, true);
                learning.decision = L"existing-icon";
                learning.reason = L"resolver-unique-match";
            }
        }
        state.valid = true;
        g_identityStateV1 = std::move(state);
        return learning;
    }

    // A Windows registration alias can re-associate a runtime handle only
    // after TrayKeeper has already tied that handle to an IconId in memory.
    if (runtimeIconIds.size() == 1) {
        auto runtimeIcon = findIcon(runtimeIconIds.front());
        if (runtimeIcon != state.icons.end()) {
            learning.iconId = runtimeIcon->iconId;
            learning.applicationId = runtimeIcon->applicationId;
            learning.iconState = runtimeIcon->state;
            if ((appIds.size() == 1 && !runtimeIcon->applicationId.empty() &&
                 appIds.front() != runtimeIcon->applicationId) ||
                (!resolution.candidateIconIds.empty() &&
                 !ContainsString(resolution.candidateIconIds, runtimeIcon->iconId))) {
                learning.resolverOutcome = IdentityResolverOutcome::Conflict;
                learning.conflictingEvidence = resolution.supportingEvidence;
                makeUnresolved(runtimeIcon->applicationId,
                               L"windows-identity-alias-conflicts-with-icon-evidence");
                learning.decision = L"conflict";
            } else if (runtimeIcon->state == L"unresolvedLegacy") {
                learning.decision = L"unresolved";
                learning.reason = L"existing-unresolved-runtime-association";
            } else {
                AddObservedIdentityAliases(&*runtimeIcon, evidence, legacyKey, true);
                learning.decision = L"existing-icon";
                learning.reason = L"established-windows-identity-alias";
            }
            state.valid = true;
            g_identityStateV1 = std::move(state);
            return learning;
        }
    }
    if (runtimeIconIds.size() > 1) {
        learning.resolverOutcome = IdentityResolverOutcome::Ambiguous;
        learning.candidateIconIds = runtimeIconIds;
        makeUnresolved(appIds.size() == 1 ? appIds.front() : L"",
                       L"windows-identity-alias-matches-multiple-icons");
        state.valid = true;
        g_identityStateV1 = std::move(state);
        return learning;
    }

    std::wstring applicationId;
    bool createdApplication = false;
    if (appIds.size() == 1) {
        applicationId = appIds.front();
    } else {
        const IdentityEvidence* appIdentity = nullptr;
        for (const wchar_t* kind : {L"packageFamily", L"appUserModelId",
                                    L"publisherProduct"}) {
            auto observed = std::find_if(evidence.begin(), evidence.end(),
                [&](const IdentityEvidence& item) {
                    return item.kind == kind && !item.value.empty();
                });
            if (observed != evidence.end()) {
                appIdentity = &*observed;
                break;
            }
        }
        std::wstring newApplicationId;
        if (!createUuid(&newApplicationId)) {
            learning.reason = L"application-uuid-generation-failed";
            learning.decision = L"unresolved";
            state.valid = true;
            g_identityStateV1 = std::move(state);
            return learning;
        }
        ApplicationRecord app;
        app.applicationId = newApplicationId;
        app.identityKind = appIdentity ? appIdentity->kind : L"unknown";
        app.identityValue = appIdentity
            ? NormalizeIdentityEvidence(appIdentity->kind, appIdentity->value) : L"";
        state.applications.push_back(std::move(app));
        applicationId = newApplicationId;
        createdApplication = true;
    }

    std::size_t appIconCount = 0;
    for (const IconRecord& icon : state.icons)
        if (icon.applicationId == applicationId && icon.state != L"retired")
            appIconCount++;
    const bool stableApplication = [&]() {
        auto app = std::find_if(state.applications.begin(), state.applications.end(),
            [&](const ApplicationRecord& item) {
                return item.applicationId == applicationId;
            });
        return app != state.applications.end() && app->identityKind != L"unknown" &&
               !app->identityValue.empty();
    }();
    const bool enoughIconEvidence = HasStrongIconEvidence(evidence) &&
        (appIconCount == 0 || HasDistinctCorroboratedNewIconEvidence(
            state, applicationId, evidence));
    const bool makeActive = stableApplication && enoughIconEvidence;

    std::wstring newIconId;
    if (!createUuid(&newIconId)) {
        learning.reason = L"icon-uuid-generation-failed";
        learning.decision = createdApplication ? L"new-application" : L"unresolved";
        learning.applicationId = applicationId;
        learning.createdApplication = createdApplication;
        state.valid = true;
        g_identityStateV1 = std::move(state);
        return learning;
    }
    IconRecord newIcon;
    newIcon.iconId = newIconId;
    newIcon.applicationId = applicationId;
    newIcon.state = makeActive ? L"active" : L"unresolvedLegacy";
    newIcon.legacyKey = legacyKey;
    AddObservedIdentityAliases(&newIcon, evidence, legacyKey, false);
    state.icons.push_back(std::move(newIcon));

    learning.applicationId = applicationId;
    learning.iconId = newIconId;
    learning.iconState = makeActive ? L"active" : L"unresolvedLegacy";
    learning.createdApplication = createdApplication;
    learning.createdIcon = true;
    learning.decision = createdApplication ? L"new-application" :
        (makeActive ? L"existing-application-new-icon" : L"unresolved");
    learning.reason = !stableApplication ? L"application-identity-unavailable" :
        (!enoughIconEvidence ? L"insufficient-distinct-icon-evidence" :
         (createdApplication ? L"new-application-observed" : L"new-icon-evidence"));
    state.valid = true;
    g_identityStateV1 = std::move(state);
    return learning;
}

std::wstring JoinNames(const std::vector<std::wstring>& values) {
    std::wstring result;
    for (const auto& value : values) {
        if (!result.empty()) result += L",";
        result += value;
    }
    return result;
}

std::wstring EscapeDiagnosticField(const std::wstring& value) {
    std::wstring result = EscapeIdentityField(value);
    std::wstring escaped;
    for (wchar_t c : result) {
        if (c == L'"') escaped += L"\\\"";
        else escaped += c;
    }
    return escaped;
}

void LogIdentityV1Resolution(std::uint64_t windowsIdentity) {
    const auto evidence = CollectIdentityEvidence(windowsIdentity);
    const std::wstring logicalKey = BuildLogicalKey(windowsIdentity);
    const IdentityLearningResult learning =
        LearnIdentityV1Observation(windowsIdentity, evidence, logicalKey);
    std::vector<std::wstring> kinds;
    for (const auto& item : evidence)
        if (item.kind != L"windowsIdentity" && !ContainsString(kinds, item.kind))
            kinds.push_back(item.kind);

    const wchar_t* comparison = L"no-comparable-result";
    if (learning.resolverOutcome == IdentityResolverOutcome::UniqueMatch &&
        learning.candidateIconIds.size() == 1) {
        IdentityStateV1 state;
        {
            std::lock_guard<std::mutex> lock(g_identityV1Mutex);
            state = g_identityStateV1;
        }
        for (const IconRecord& icon : state.icons) {
            if (icon.iconId != learning.candidateIconIds.front()) continue;
            const std::wstring oldKey = icon.legacyKey;
            comparison = oldKey.empty() ? L"no-comparable-result" :
                (oldKey == logicalKey ? L"agrees" : L"disagrees");
            break;
        }
    }

    Wh_Log(L"TRAYKEEPER_IDENTITY_V1_RESOLVE outcome=%s candidates=%s evidence=%s conflict=%s reason=%s windowsIdentity=%llu compare=%s legacyHash=%s",
        ResolverOutcomeName(learning.resolverOutcome), JoinNames(learning.candidateIconIds).c_str(),
        JoinNames(learning.supportingEvidence.empty() ? kinds : learning.supportingEvidence).c_str(),
        JoinNames(learning.conflictingEvidence).c_str(), learning.resolverReason.c_str(),
        static_cast<unsigned long long>(windowsIdentity), comparison,
        logicalKey.empty() ? L"none" : EvidenceHash(logicalKey).c_str());

    if (learning.createdApplication) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_CREATED record=application applicationId=%s iconId=none reason=%s",
               learning.applicationId.c_str(), learning.reason.c_str());
    }
    if (learning.createdIcon) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_CREATED record=icon applicationId=%s iconId=%s state=%s reason=%s",
               learning.applicationId.empty() ? L"none" : learning.applicationId.c_str(),
               learning.iconId.c_str(),
               learning.iconState.empty() ? L"unknown" : learning.iconState.c_str(),
               learning.reason.c_str());
    }
    Wh_Log(L"TRAYKEEPER_IDENTITY_V1_LEARN windowsIdentity=%llu applicationId=%s iconId=%s decision=%s v1Outcome=%s candidates=%s evidence=%s reason=%s recordsCreated=%d",
           static_cast<unsigned long long>(windowsIdentity),
           learning.applicationId.empty() ? L"none" : learning.applicationId.c_str(),
           learning.iconId.empty() ? L"none" : learning.iconId.c_str(),
           learning.decision.c_str(), ResolverOutcomeName(learning.resolverOutcome),
           JoinNames(learning.candidateIconIds).c_str(),
           JoinNames(learning.supportingEvidence.empty() ? kinds : learning.supportingEvidence).c_str(),
           learning.reason.c_str(),
           learning.createdApplication || learning.createdIcon ? 1 : 0);
    const std::wstring escapedLegacyKey = EscapeDiagnosticField(
        logicalKey.empty() ? L"<empty>" : logicalKey);
    Wh_Log(L"TRAYKEEPER_IDENTITY_V1_COMPARE windowsIdentity=%llu legacyKey=\"%s\" v1Outcome=%s v1ApplicationId=%s v1IconId=%s",
           static_cast<unsigned long long>(windowsIdentity), escapedLegacyKey.c_str(),
           ResolverOutcomeName(learning.resolverOutcome),
           learning.applicationId.empty() ? L"none" : learning.applicationId.c_str(),
           learning.iconId.empty() ? L"none" : learning.iconId.c_str());
}

void QueueIdentityV1Diagnostic(std::uint64_t windowsIdentity) {
    try {
        if (!windowsIdentity || !g_identityDiagnosticWorkerEnabled.load(std::memory_order_acquire))
            return;
        std::unique_lock<std::mutex> queueLock(g_identityDiagnosticQueueMutex,
                                               std::try_to_lock);
        if (!queueLock.owns_lock()) {
            g_identityDiagnosticDropped.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (!g_identityDiagnosticWorkerEnabled.load(std::memory_order_relaxed)) {
            return;
        }
        const ULONGLONG now = GetTickCount64();
        for (const RecentIdentityDiagnostic& recent : g_recentIdentityDiagnostics) {
            if (recent.identity == windowsIdentity && now - recent.tick < 2000) {
                return;
            }
        }
        if (g_identityDiagnosticQueueCount == kIdentityDiagnosticQueueCapacity) {
            g_identityDiagnosticDropped.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        g_recentIdentityDiagnostics[g_recentIdentityDiagnosticNext] = {windowsIdentity, now};
        g_recentIdentityDiagnosticNext =
            (g_recentIdentityDiagnosticNext + 1) % kIdentityDiagnosticRecentCapacity;
        const std::size_t tail =
            (g_identityDiagnosticQueueHead + g_identityDiagnosticQueueCount) %
            kIdentityDiagnosticQueueCapacity;
        g_identityDiagnosticQueue[tail] = windowsIdentity;
        g_identityDiagnosticQueueCount++;
        HANDLE workEvent = g_identityDiagnosticWorkEvent;
        if (!workEvent || !SetEvent(workEvent))
            g_identityDiagnosticDropped.fetch_add(1, std::memory_order_relaxed);
    } catch (...) {
        g_identityDiagnosticDropped.fetch_add(1, std::memory_order_relaxed);
    }
}

DWORD WINAPI IdentityV1DiagnosticWorkerThread(void*) {
    try {
    HANDLE waitHandles[] = {g_identityDiagnosticStopEvent,
                            g_identityDiagnosticWorkEvent};
    for (;;) {
        const DWORD waitResult = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
        if (waitResult == WAIT_OBJECT_0) break;
        if (waitResult != WAIT_OBJECT_0 + 1) {
            Wh_Log(L"TRAYKEEPER_IDENTITY_V1_WORKER waitFailed=%lu", GetLastError());
            break;
        }
        for (std::size_t processed = 0; processed < 8; processed++) {
            std::uint64_t identity = 0;
            {
                std::lock_guard<std::mutex> lock(g_identityDiagnosticQueueMutex);
                if (g_identityDiagnosticQueueCount == 0) break;
                identity = g_identityDiagnosticQueue[g_identityDiagnosticQueueHead];
                g_identityDiagnosticQueueHead =
                    (g_identityDiagnosticQueueHead + 1) % kIdentityDiagnosticQueueCapacity;
                g_identityDiagnosticQueueCount--;
            }
            try {
                LogIdentityV1Resolution(identity);
            } catch (...) {
                Wh_Log(L"TRAYKEEPER_IDENTITY_V1_WORKER observationFailed=1 windowsIdentity=%llu",
                    static_cast<unsigned long long>(identity));
            }
        }
        bool moreQueued = false;
        {
            std::lock_guard<std::mutex> lock(g_identityDiagnosticQueueMutex);
            moreQueued = g_identityDiagnosticQueueCount != 0;
        }
        const auto dropped = g_identityDiagnosticDropped.exchange(0, std::memory_order_relaxed);
        if (dropped) Wh_Log(L"TRAYKEEPER_IDENTITY_V1_WORKER dropped=%llu",
            dropped);
        if (moreQueued && g_identityDiagnosticWorkEvent)
            SetEvent(g_identityDiagnosticWorkEvent);
    }
    return 0;
    } catch (...) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_WORKER fatalFailure=1");
        g_identityDiagnosticWorkerEnabled.store(false, std::memory_order_release);
        return 1;
    }
}

void StartIdentityV1DiagnosticWorker() {
    std::lock_guard<std::mutex> lock(g_identityDiagnosticLifecycleMutex);
    if (g_identityDiagnosticThread || g_identityDiagnosticWorkEvent ||
        !kIdentityV1DiagnosticsEnabled ||
        !g_identityV1SelfTestPassed.load(std::memory_order_acquire)) return;
    g_identityDiagnosticWorkEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_identityDiagnosticStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_identityDiagnosticWorkEvent || !g_identityDiagnosticStopEvent) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_WORKER startFailed=%lu", GetLastError());
        if (g_identityDiagnosticWorkEvent) CloseHandle(g_identityDiagnosticWorkEvent);
        if (g_identityDiagnosticStopEvent) CloseHandle(g_identityDiagnosticStopEvent);
        g_identityDiagnosticWorkEvent = nullptr;
        g_identityDiagnosticStopEvent = nullptr;
        return;
    }
    g_identityDiagnosticThread = CreateThread(nullptr, 0,
        IdentityV1DiagnosticWorkerThread, nullptr, 0, nullptr);
    if (!g_identityDiagnosticThread) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_WORKER startFailed=%lu", GetLastError());
        CloseHandle(g_identityDiagnosticWorkEvent);
        CloseHandle(g_identityDiagnosticStopEvent);
        g_identityDiagnosticWorkEvent = nullptr;
        g_identityDiagnosticStopEvent = nullptr;
        return;
    }
    g_identityDiagnosticWorkerEnabled.store(true, std::memory_order_release);
    Wh_Log(L"TRAYKEEPER_IDENTITY_V1_WORKER started=1 queueCapacity=%llu",
        static_cast<unsigned long long>(kIdentityDiagnosticQueueCapacity));
}

void StopIdentityV1DiagnosticWorker() {
    std::lock_guard<std::mutex> lock(g_identityDiagnosticLifecycleMutex);
    g_identityDiagnosticWorkerEnabled.store(false, std::memory_order_release);
    {
        // Synchronize with a callback that may have loaded the work-event handle.
        std::lock_guard<std::mutex> queueLock(g_identityDiagnosticQueueMutex);
    }
    if (g_identityDiagnosticStopEvent) SetEvent(g_identityDiagnosticStopEvent);
    if (g_identityDiagnosticThread) {
        WaitForSingleObject(g_identityDiagnosticThread, INFINITE);
        CloseHandle(g_identityDiagnosticThread);
        g_identityDiagnosticThread = nullptr;
    }
    if (g_identityDiagnosticWorkEvent) CloseHandle(g_identityDiagnosticWorkEvent);
    if (g_identityDiagnosticStopEvent) CloseHandle(g_identityDiagnosticStopEvent);
    g_identityDiagnosticWorkEvent = nullptr;
    g_identityDiagnosticStopEvent = nullptr;
    std::lock_guard<std::mutex> queueLock(g_identityDiagnosticQueueMutex);
    g_identityDiagnosticQueueHead = 0;
    g_identityDiagnosticQueueCount = 0;
}

void InitializeIdentityV1Diagnostics() {
    if (!kIdentityV1DiagnosticsEnabled ||
        !g_identityV1SelfTestPassed.load(std::memory_order_acquire)) return;
    bool alreadyInitialized = false;
    std::size_t retainedApplications = 0;
    std::size_t retainedIcons = 0;
    {
        std::lock_guard<std::mutex> lock(g_identityV1Mutex);
        alreadyInitialized = g_identityV1RuntimeInitialized;
        if (alreadyInitialized) {
            retainedApplications = g_identityStateV1.applications.size();
            retainedIcons = g_identityStateV1.icons.size();
        }
    }
    if (alreadyInitialized) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_LOAD retainedInMemory=1 applications=%llu icons=%llu writes=0 authoritative=0",
               static_cast<unsigned long long>(retainedApplications),
               static_cast<unsigned long long>(retainedIcons));
        return;
    }
    try {
    std::wstring stateText, orderText;
    IdentityStateV1 state;
    std::vector<IdentityOrderEntry> order;
    const bool stateRead = ReadWindhawkString(kIdentityStateV1ValueName, &stateText);
    const bool stateValid = stateRead && ParseIdentityStateV1(stateText, &state);
    const bool orderRead = ReadWindhawkString(kIdentityOrderV1ValueName, &orderText);
    const bool orderValid = stateValid && orderRead && ParseIdentityOrderV1(orderText, state, &order);
    std::size_t applicationCount = stateValid ? state.applications.size() : 0;
    std::size_t iconCount = stateValid ? state.icons.size() : 0;
    std::size_t orderCount = orderValid ? order.size() : 0;
    {
        std::lock_guard<std::mutex> lock(g_identityV1Mutex);
        if (!stateValid) state = IdentityStateV1{};
        state.valid = true;
        g_identityStateV1 = std::move(state);
        g_identityOrderV1 = orderValid ? std::move(order) : std::vector<IdentityOrderEntry>{};
        g_identityOrderV1Valid = orderValid;
        g_identityV1RuntimeInitialized = true;
    }
    Wh_Log(L"TRAYKEEPER_IDENTITY_V1_LOAD stateRead=%d stateValid=%d applications=%llu icons=%llu orderRead=%d orderValid=%d orderEntries=%llu writes=0 authoritative=0",
        stateRead ? 1 : 0, stateValid ? 1 : 0,
        static_cast<unsigned long long>(applicationCount),
        static_cast<unsigned long long>(iconCount),
        orderRead ? 1 : 0, orderValid ? 1 : 0,
        static_cast<unsigned long long>(orderCount));
    } catch (...) {
        {
            std::lock_guard<std::mutex> lock(g_identityV1Mutex);
            g_identityStateV1 = IdentityStateV1{};
            g_identityStateV1.valid = true;
            g_identityOrderV1.clear();
            g_identityOrderV1Valid = false;
            g_identityV1RuntimeInitialized = true;
        }
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_LOAD failed=1 activeStateCleared=1 writes=0");
    }
}

void LogIdentityV1MigrationPreview() {
    if (!kIdentityV1DiagnosticsEnabled ||
        !g_identityV1SelfTestPassed.load(std::memory_order_acquire)) return;
    try {
    std::wstring oldText;
    if (!ReadWindhawkString(kCanonicalOrderValueName, &oldText)) {
        {
            std::lock_guard<std::mutex> lock(g_identityV1PreviewMutex);
            g_identityV1V200PreviewValid = false;
            g_identityV1V200PreviewText.clear();
        }
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_MIGRATION_PREVIEW status=unavailable sourceChanged=0");
        return;
    }
    const std::wstring prefix = std::wstring(kCanonicalStorageHeader) + L"\n";
    if (oldText.compare(0, prefix.size(), prefix) != 0) {
        {
            std::lock_guard<std::mutex> lock(g_identityV1PreviewMutex);
            g_identityV1V200PreviewValid = false;
            g_identityV1V200PreviewText.clear();
        }
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_MIGRATION_PREVIEW status=invalid-v200 sourceChanged=0 sourceHash=%s",
            EvidenceHash(oldText).c_str());
        return;
    }
    IdentityStateV1 state;
    { std::lock_guard<std::mutex> lock(g_identityV1Mutex); state = g_identityStateV1; }
    const std::wstring sourceHash = EvidenceHash(oldText);
    {
        std::lock_guard<std::mutex> lock(g_identityV1PreviewMutex);
        g_identityV1V200PreviewHash = sourceHash;
        g_identityV1V200PreviewText = oldText;
        g_identityV1V200PreviewValid = true;
    }
    std::vector<std::wstring> alreadyProposed;
    unsigned int unique = 0, unresolved = 0, ambiguous = 0, conflicts = 0;
    std::size_t entryIndex = 0;
    std::size_t pos = prefix.size();
    while (pos < oldText.size()) {
        std::size_t end = oldText.find(L'\n', pos);
        if (end == std::wstring::npos) end = oldText.size();
        const std::wstring key = oldText.substr(pos, end-pos);
        pos = end + (end < oldText.size() ? 1 : 0);
        if (key.empty()) continue;
        const std::size_t index = entryIndex++;
        std::vector<std::wstring> matches;
        std::vector<std::wstring> fieldMatches;
        std::vector<std::wstring> aliasMatches;
        if (state.valid) for (const IconRecord& icon : state.icons) {
            bool hit = icon.legacyKey == key;
            if (hit) fieldMatches.push_back(icon.iconId);
            for (const AliasRecord& alias : icon.aliases)
                if (alias.scope == L"icon" && alias.kind == L"legacyKey" &&
                    alias.value == key) {
                    hit = true;
                    aliasMatches.push_back(icon.iconId);
                }
            if (hit) matches.push_back(icon.iconId);
        }
        std::sort(matches.begin(), matches.end());
        matches.erase(std::unique(matches.begin(), matches.end()), matches.end());
        std::sort(fieldMatches.begin(), fieldMatches.end());
        fieldMatches.erase(std::unique(fieldMatches.begin(), fieldMatches.end()), fieldMatches.end());
        std::sort(aliasMatches.begin(), aliasMatches.end());
        aliasMatches.erase(std::unique(aliasMatches.begin(), aliasMatches.end()), aliasMatches.end());
        std::wstring proposed;
        const wchar_t* disposition = L"unresolved";
        std::wstring reason = L"no-exact-legacy-alias";
        std::vector<std::wstring> crossSourceMatches = fieldMatches;
        for (const auto& id : aliasMatches)
            if (!ContainsString(crossSourceMatches, id)) crossSourceMatches.push_back(id);
        if (!fieldMatches.empty() && !aliasMatches.empty() && crossSourceMatches.size() > 1) {
            conflicts++;
            disposition = L"conflicting";
            reason = L"legacy-key-field-and-alias-disagree";
            proposed = L"CONFLICT_PREVIEW_ONLY";
        } else if (matches.size() > 1) {
            ambiguous++;
            disposition = L"ambiguous";
            reason = L"multiple-icon-ids-match-exact-key";
            proposed = L"AMBIGUOUS_PREVIEW_ONLY";
        } else if (matches.size() == 1) {
            const auto icon = std::find_if(state.icons.begin(), state.icons.end(),
                [&](const IconRecord& candidate) { return candidate.iconId == matches.front(); });
            if (icon == state.icons.end() || icon->state == L"retired") {
                unresolved++;
                reason = L"retired-record-not-mappable";
                proposed = L"UNRESOLVED_PREVIEW_ONLY";
            } else if (icon->state == L"unresolvedLegacy") {
                unresolved++;
                reason = L"legacy-record-not-confirmed";
                proposed = L"UNRESOLVED_PREVIEW_ONLY";
            } else if (ContainsString(alreadyProposed, matches.front())) {
                conflicts++;
                disposition = L"conflicting";
                reason = L"icon-id-already-used-by-earlier-v200-entry";
                proposed = L"CONFLICT_PREVIEW_ONLY";
            } else {
                unique++;
                disposition = L"unique";
                reason = L"exact-legacy-key-match";
                proposed = L"ICON_ID:" + matches.front();
                alreadyProposed.push_back(matches.front());
            }
        } else {
            unresolved++;
            proposed = L"UNRESOLVED_PREVIEW_ONLY";
        }
        const std::wstring escapedKey = EscapeDiagnosticField(key);
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_MIGRATION_ENTRY index=%llu result=%s reason=%s sourceKey=\"%s\" proposed=%s previewOnly=1 candidates=%s",
            static_cast<unsigned long long>(index), disposition, reason.c_str(),
            escapedKey.c_str(), proposed.c_str(), JoinNames(matches).c_str());
    }
    Wh_Log(L"TRAYKEEPER_IDENTITY_V1_MIGRATION_PREVIEW entries=%llu unique=%u unresolved=%u ambiguous=%u conflicts=%u sourceHash=%s sourceChanged=0 writes=0 order=per-index-entry-logs",
        static_cast<unsigned long long>(entryIndex), unique, unresolved, ambiguous, conflicts,
        sourceHash.c_str());
    } catch (...) {
        std::lock_guard<std::mutex> lock(g_identityV1PreviewMutex);
        g_identityV1V200PreviewValid = false;
        g_identityV1V200PreviewText.clear();
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_MIGRATION_PREVIEW failed=1 sourceChanged=unknown writes=0");
    }
}

void LogIdentityV1V200PostInitializationCheck() {
    if (!kIdentityV1DiagnosticsEnabled) return;
    try {
    std::wstring before;
    std::wstring beforeHash;
    {
        std::lock_guard<std::mutex> lock(g_identityV1PreviewMutex);
        if (!g_identityV1V200PreviewValid) return;
        before = g_identityV1V200PreviewText;
        beforeHash = g_identityV1V200PreviewHash;
    }
    std::wstring current;
    if (!ReadWindhawkString(kCanonicalOrderValueName, &current)) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_V200_CHECK readable=0 sourceChanged=unknown");
        return;
    }
    const std::wstring currentHash = EvidenceHash(current);
    Wh_Log(L"TRAYKEEPER_IDENTITY_V1_V200_CHECK readable=1 sourceChanged=%d beforeHash=%s afterHash=%s writer=diagnostic-build-or-external-instance",
        current == before ? 0 : 1, beforeHash.c_str(), currentHash.c_str());
    } catch (...) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_V200_CHECK failed=1 sourceChanged=unknown");
    }
}

bool QueryPromotedValue(
    std::uint64_t identity,
    DWORD* value
) {
    return QueryDwordValue(
        MakeTrayEntrySubkey(identity),
        kIsPromotedValueName,
        value
    );
}

bool LookupPromotedSnapshot(
    std::uint64_t identity,
    DWORD* value
) {
    std::lock_guard<std::mutex> lock(g_registrySnapshotMutex);
    const auto item = g_lastPromotedValues.find(identity);
    if (item == g_lastPromotedValues.end()) {
        return false;
    }
    if (value) {
        *value = item->second;
    }
    return true;
}

bool WasRecentlyMovedInternally(
    std::uint64_t identity
) {
    std::lock_guard<std::mutex> lock(
        g_internalMoveWindowMutex
    );

    const ULONGLONG now = GetTickCount64();
    for (auto iterator = g_recentInternalMoveWindows.begin();
         iterator != g_recentInternalMoveWindows.end();) {
        if (iterator->second + 5000 < now) {
            iterator = g_recentInternalMoveWindows.erase(iterator);
        } else {
            ++iterator;
        }
    }

    auto found = g_recentInternalMoveWindows.find(identity);
    return found != g_recentInternalMoveWindows.end() &&
           found->second + 2000 >= now;
}

void MarkInternalMoveWindow(
    std::uint64_t identity
) {
    if (!identity) {
        return;
    }

    std::lock_guard<std::mutex> lock(
        g_internalMoveWindowMutex
    );
    g_recentInternalMoveWindows[identity] = GetTickCount64();
}

std::map<std::uint64_t, DWORD> CapturePromotedRegistrySnapshot() {
    std::map<std::uint64_t, DWORD> snapshot;
    HKEY root = nullptr;
    if (RegOpenKeyExW(
            HKEY_CURRENT_USER,
            kNotifyIconSettingsPath,
            0,
            KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE,
            &root) != ERROR_SUCCESS) {
        return snapshot;
    }

    for (DWORD index = 0;; index++) {
        wchar_t subkeyName[256]{};
        DWORD nameLength = ARRAYSIZE(subkeyName);
        const LONG enumResult = RegEnumKeyExW(
            root, index, subkeyName, &nameLength, nullptr, nullptr, nullptr, nullptr);
        if (enumResult != ERROR_SUCCESS) {
            break;
        }

        wchar_t* end = nullptr;
        const unsigned long long parsed = _wcstoui64(subkeyName, &end, 10);
        if (!end || *end != L'\0' || parsed == 0) {
            continue;
        }

        DWORD promoted = 0;
        if (QueryPromotedValue(static_cast<std::uint64_t>(parsed), &promoted)) {
            snapshot[static_cast<std::uint64_t>(parsed)] = promoted;
        }
    }

    RegCloseKey(root);
    return snapshot;
}

DWORD WINAPI NotifyIconSettingsWatcherThread(void*) {
    HKEY root = nullptr;
    const LONG openResult = RegOpenKeyExW(
        HKEY_CURRENT_USER,
        kNotifyIconSettingsPath,
        0,
        KEY_NOTIFY | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE,
        &root);
    if (openResult != ERROR_SUCCESS) {
        Wh_Log(L"TRAYKEEPER_DIAG_REGWATCH_START_FAILED error=%ld", openResult);
        return 0;
    }

    HANDLE changeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!changeEvent) {
        RegCloseKey(root);
        Wh_Log(L"TRAYKEEPER_DIAG_REGWATCH_START_FAILED error=%lu", GetLastError());
        return 0;
    }

    auto baseline = CapturePromotedRegistrySnapshot();
    {
        std::lock_guard<std::mutex> lock(g_registrySnapshotMutex);
        g_lastPromotedValues = baseline;
    }
    Wh_Log(L"TRAYKEEPER_DIAG_REGWATCH_READY tracked=%llu",
           static_cast<unsigned long long>(baseline.size()));

    HANDLE waitHandles[] = {g_registryWatcherStopEvent, changeEvent};
    const wchar_t* exitReason = L"stop-requested";
    while (!g_registryWatcherStop.load(std::memory_order_acquire)) {
        // Re-arm after each notification and wait for a 250 ms quiet period.
        // Explorer may update several NotifyIconSettings values in one burst;
        // taking a full registry snapshot for each individual write is wasteful.
        bool watcherFailed = false;
        for (;;) {
            const LONG notifyResult = RegNotifyChangeKeyValue(
                root, TRUE,
                REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME,
                changeEvent, TRUE);
            if (notifyResult != ERROR_SUCCESS) {
                Wh_Log(L"TRAYKEEPER_DIAG_REGWATCH_NOTIFY_FAILED error=%ld", notifyResult);
                exitReason = L"notify-failed";
                watcherFailed = true;
                break;
            }

            const DWORD waitResult = WaitForMultipleObjects(
                2, waitHandles, FALSE, 250);
            if (waitResult == WAIT_OBJECT_0 ||
                g_registryWatcherStop.load(std::memory_order_acquire)) {
                break;
            }
            if (waitResult == WAIT_TIMEOUT) {
                break;
            }
            if (waitResult != WAIT_OBJECT_0 + 1) {
                Wh_Log(L"TRAYKEEPER_DIAG_REGWATCH_WAIT_FAILED error=%lu", GetLastError());
                exitReason = L"wait-failed";
                watcherFailed = true;
                break;
            }
        }
        if (watcherFailed ||
            g_registryWatcherStop.load(std::memory_order_acquire)) {
            break;
        }

        const auto current = CapturePromotedRegistrySnapshot();
        std::map<std::uint64_t, DWORD> previous;
        {
            std::lock_guard<std::mutex> lock(g_registrySnapshotMutex);
            previous.swap(g_lastPromotedValues);
            g_lastPromotedValues = current;
        }

        for (const auto& item : current) {
            auto old = previous.find(item.first);
            if (old != previous.end() && old->second == item.second) {
                continue;
            }
            const std::wstring logicalKey = BuildLogicalKey(item.first);
            Wh_Log(L"TRAYKEEPER_DIAG_ISPROMOTED_CHANGE identity=%llu old=%s%lu new=%lu origin=%s key=\"%s\"",
                   static_cast<unsigned long long>(item.first),
                   old == previous.end() ? L"<missing>/" : L"",
                   old == previous.end() ? 0 : old->second,
                   item.second,
                   WasRecentlyMovedInternally(item.first) ? L"recent-internal-move-window" : L"unattributed",
                   logicalKey.c_str());
        }
        for (const auto& item : previous) {
            if (current.find(item.first) != current.end()) {
                continue;
            }
            const std::wstring logicalKey = BuildLogicalKey(item.first);
            Wh_Log(L"TRAYKEEPER_DIAG_ISPROMOTED_REMOVED identity=%llu old=%lu origin=%s key=\"%s\"",
                   static_cast<unsigned long long>(item.first), item.second,
                   WasRecentlyMovedInternally(item.first) ? L"recent-internal-move-window" : L"unattributed",
                   logicalKey.c_str());
        }
    }

    CloseHandle(changeEvent);
    RegCloseKey(root);
    Wh_Log(L"TRAYKEEPER_DIAG_REGWATCH_STOPPED reason=%s", exitReason);
    return 0;
}

void StartRegistryDiagnostics() {
    std::lock_guard<std::mutex> lifecycleLock(
        g_registryWatcherLifecycleMutex);
    if (g_registryWatcherThread || g_registryWatcherStopEvent) {
        return;
    }

    g_registryWatcherStop.store(false, std::memory_order_release);
    g_registryWatcherStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_registryWatcherStopEvent) {
        Wh_Log(L"TRAYKEEPER_DIAG_REGWATCH_START_FAILED error=%lu", GetLastError());
        return;
    }
    g_registryWatcherThread = CreateThread(
        nullptr, 0, NotifyIconSettingsWatcherThread, nullptr, 0, nullptr);
    if (!g_registryWatcherThread) {
        Wh_Log(L"TRAYKEEPER_DIAG_REGWATCH_START_FAILED error=%lu", GetLastError());
        CloseHandle(g_registryWatcherStopEvent);
        g_registryWatcherStopEvent = nullptr;
    }
}

void StopRegistryDiagnostics(const wchar_t* reason) {
    std::lock_guard<std::mutex> lifecycleLock(
        g_registryWatcherLifecycleMutex);
    Wh_Log(L"TRAYKEEPER_DIAG_REGWATCH_STOP_REQUEST reason=%s",
           reason ? reason : L"unspecified");
    g_registryWatcherStop.store(true, std::memory_order_release);
    if (g_registryWatcherStopEvent) {
        SetEvent(g_registryWatcherStopEvent);
    }
    if (g_registryWatcherThread) {
        WaitForSingleObject(g_registryWatcherThread, INFINITE);
        CloseHandle(g_registryWatcherThread);
        g_registryWatcherThread = nullptr;
    }
    if (g_registryWatcherStopEvent) {
        CloseHandle(g_registryWatcherStopEvent);
        g_registryWatcherStopEvent = nullptr;
    }
}

UIOrderSnapshot CaptureUIOrderSnapshot() {
    UIOrderSnapshot snapshot;

    for (
        int attempt = 0;
        attempt <
            3;
        attempt++
    ) {
        DWORD registryType =
            REG_NONE;

        DWORD requiredBytes =
            0;

        LONG status =
            RegGetValueW(
                HKEY_CURRENT_USER,
                kNotifyIconSettingsPath,
                kUIOrderListValueName,
                RRF_RT_REG_BINARY,
                &registryType,
                nullptr,
                &requiredBytes
            );

        snapshot.status =
            status;

        if (
            status !=
            ERROR_SUCCESS
        ) {
            return snapshot;
        }

        std::vector<BYTE> data(
            requiredBytes
        );

        DWORD actualBytes =
            requiredBytes;

        status =
            RegGetValueW(
                HKEY_CURRENT_USER,
                kNotifyIconSettingsPath,
                kUIOrderListValueName,
                RRF_RT_REG_BINARY,
                &registryType,
                data.empty()
                    ? nullptr
                    : data.data(),
                &actualBytes
            );

        if (
            status ==
            ERROR_MORE_DATA
        ) {
            continue;
        }

        snapshot.status =
            status;

        if (
            status !=
            ERROR_SUCCESS
        ) {
            return snapshot;
        }

        if (
            actualBytes %
                sizeof(
                    std::uint64_t
                ) !=
            0
        ) {
            snapshot.status =
                ERROR_INVALID_DATA;

            return snapshot;
        }

        snapshot.entries.resize(
            actualBytes /
            sizeof(
                std::uint64_t
            )
        );

        if (
            actualBytes !=
            0
        ) {
            std::memcpy(
                snapshot.entries.data(),
                data.data(),
                actualBytes
            );
        }

        snapshot.valid =
            true;

        return snapshot;
    }

    snapshot.status =
        ERROR_MORE_DATA;

    return snapshot;
}

unsigned int CountIdentity(
    const UIOrderSnapshot& snapshot,
    std::uint64_t identity
) {
    if (
        !snapshot.valid ||
        identity ==
            0
    ) {
        return 0;
    }

    return
        static_cast<unsigned int>(
            std::count(
                snapshot.entries.begin(),
                snapshot.entries.end(),
                identity
            )
        );
}

std::vector<LogicalSnapshotEntry>
BuildLogicalSnapshot(
    const UIOrderSnapshot& snapshot
) {
    std::vector<LogicalSnapshotEntry>
        result;

    if (
        !snapshot.valid
    ) {
        return result;
    }

    result.reserve(
        snapshot.entries.size()
    );

    for (
        std::uint64_t identity :
        snapshot.entries
    ) {
        LogicalSnapshotEntry entry;

        entry.identity =
            identity;

        entry.key =
            BuildLogicalKey(
                identity
            );

        result.push_back(
            std::move(
                entry
            )
        );
    }

    for (
        std::size_t index = 0;
        index <
            result.size();
        index++
    ) {
        if (
            result[index].key.empty()
        ) {
            continue;
        }

        unsigned int occurrences =
            0;

        for (
            const LogicalSnapshotEntry& candidate :
            result
        ) {
            if (
                candidate.key ==
                result[index].key
            ) {
                occurrences++;
            }
        }

        result[index].unique =
            occurrences ==
            1;
    }

    return result;
}

bool ContainsCanonicalKeyLocked(
    const std::wstring& key
) {
    return
        std::find(
            g_canonicalOrder.begin(),
            g_canonicalOrder.end(),
            key
        ) !=
        g_canonicalOrder.end();
}

std::wstring SerializeCanonicalOrderLocked() {
    std::wstring serialized =
        kCanonicalStorageHeader;

    serialized +=
        L'\n';

    for (
        const std::wstring& key :
        g_canonicalOrder
    ) {
        serialized +=
            key;

        serialized +=
            L'\n';
    }

    return serialized;
}

bool PersistCanonicalOrderLocked() {
    if (kIdentityV1DiagnosticsEnabled) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_V1_V200_WRITE_BLOCKED attempted=1 entries=%llu",
            static_cast<unsigned long long>(g_canonicalOrder.size()));
        return false;
    }

    const std::wstring serialized =
        SerializeCanonicalOrderLocked();

    const BOOL succeeded =
        Wh_SetStringValue(
            kCanonicalOrderValueName,
            serialized.c_str()
        );

    Wh_Log(
        L"TRAYKEEPER_CANONICAL_WRITE "
        L"succeeded=%d "
        L"entries=%llu "
        L"chars=%llu",
        succeeded
            ? 1
            : 0,
        static_cast<unsigned long long>(
            g_canonicalOrder.size()
        ),
        static_cast<unsigned long long>(
            serialized.size()
        )
    );

    if (succeeded != FALSE) {
        g_persistedCanonicalOrder = g_canonicalOrder;
        return true;
    }

    return false;
}

bool FindUniquePackageFamilyForGuidKey(
    const std::wstring& guidKey,
    std::wstring* packageFamilyKey
) {
    if (!packageFamilyKey || guidKey.compare(0, 5, L"guid:") != 0) {
        return false;
    }

    packageFamilyKey->clear();

    HKEY root = nullptr;
    if (RegOpenKeyExW(
            HKEY_CURRENT_USER,
            kNotifyIconSettingsPath,
            0,
            KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE,
            &root) != ERROR_SUCCESS) {
        return false;
    }

    bool ambiguous = false;
    bool enumerationComplete = false;
    bool evidenceComplete = true;
    for (DWORD index = 0;; index++) {
        wchar_t subkeyName[256]{};
        DWORD nameLength = ARRAYSIZE(subkeyName);
        const LONG enumResult = RegEnumKeyExW(
            root, index, subkeyName, &nameLength,
            nullptr, nullptr, nullptr, nullptr);
        if (enumResult == ERROR_NO_MORE_ITEMS) {
            enumerationComplete = true;
            break;
        }
        if (enumResult != ERROR_SUCCESS) {
            break;
        }

        std::wstring iconGuid;
        const std::wstring subkey =
            std::wstring(kNotifyIconSettingsPath) + L"\\" + subkeyName;
        if (!QueryIconGuid(subkey, &iconGuid) ||
            L"guid:" + iconGuid != guidKey) {
            continue;
        }

        const std::wstring executablePath = QueryStringValue(
            subkey, L"ExecutablePath");
        const std::wstring candidate = BuildPackageFamilyKey(executablePath);
        if (candidate.empty()) {
            evidenceComplete = false;
            continue;
        }

        if (packageFamilyKey->empty()) {
            *packageFamilyKey = candidate;
        } else if (*packageFamilyKey != candidate) {
            ambiguous = true;
            break;
        }
    }

    RegCloseKey(root);
    if (!enumerationComplete || !evidenceComplete || ambiguous) {
        packageFamilyKey->clear();
        return false;
    }

    return !packageFamilyKey->empty();
}

bool MigrateGuidCanonicalKeyToPackageFamilyLocked(
    const LogicalSnapshotEntry& liveEntry
) {
    if (kIdentityV1DiagnosticsEnabled) {
        return false;
    }

    constexpr wchar_t kPackageFamilyPrefix[] = L"package-family:";
    if (!liveEntry.unique ||
        liveEntry.key.compare(0, ARRAYSIZE(kPackageFamilyPrefix) - 1,
                              kPackageFamilyPrefix) != 0 ||
        ContainsCanonicalKeyLocked(liveEntry.key)) {
        return false;
    }

    HKEY root = nullptr;
    if (RegOpenKeyExW(
            HKEY_CURRENT_USER,
            kNotifyIconSettingsPath,
            0,
            KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE,
            &root) != ERROR_SUCCESS) {
        Wh_Log(L"TRAYKEEPER_CANONICAL_IDENTITY_MIGRATION "
               L"migrated=0 reason=\"historical-registry-unavailable\" "
               L"newKey=\"%s\"",
               liveEntry.key.c_str());
        return false;
    }

    std::vector<std::wstring> historicalGuidKeys;
    bool enumerationComplete = false;
    for (DWORD index = 0;; index++) {
        wchar_t subkeyName[256]{};
        DWORD nameLength = ARRAYSIZE(subkeyName);
        const LONG enumResult = RegEnumKeyExW(
            root, index, subkeyName, &nameLength,
            nullptr, nullptr, nullptr, nullptr);
        if (enumResult == ERROR_NO_MORE_ITEMS) {
            enumerationComplete = true;
            break;
        }
        if (enumResult != ERROR_SUCCESS) {
            break;
        }

        const std::wstring subkey =
            std::wstring(kNotifyIconSettingsPath) + L"\\" + subkeyName;
        const std::wstring executablePath = QueryStringValue(
            subkey, L"ExecutablePath");
        if (executablePath.empty()) {
            enumerationComplete = false;
            break;
        }
        if (BuildPackageFamilyKey(executablePath) != liveEntry.key) {
            continue;
        }

        std::wstring iconGuid;
        if (!QueryIconGuid(subkey, &iconGuid)) {
            continue;
        }

        const std::wstring guidKey = L"guid:" + iconGuid;
        if (std::find(historicalGuidKeys.begin(), historicalGuidKeys.end(),
                      guidKey) == historicalGuidKeys.end()) {
            historicalGuidKeys.push_back(guidKey);
        }
    }
    RegCloseKey(root);

    if (!enumerationComplete) {
        Wh_Log(L"TRAYKEEPER_CANONICAL_IDENTITY_MIGRATION "
               L"migrated=0 reason=\"historical-registry-enumeration-incomplete\" "
               L"newKey=\"%s\"",
               liveEntry.key.c_str());
        return false;
    }

    std::vector<std::size_t> matchingIndices;
    std::vector<std::wstring> matchingGuidKeys;
    for (const std::wstring& guidKey : historicalGuidKeys) {
        for (std::size_t index = 0; index < g_canonicalOrder.size(); index++) {
            if (g_canonicalOrder[index] != guidKey) {
                continue;
            }
            matchingIndices.push_back(index);
            matchingGuidKeys.push_back(guidKey);
        }
    }

    if (matchingIndices.empty()) {
        Wh_Log(L"TRAYKEEPER_CANONICAL_IDENTITY_MIGRATION "
               L"migrated=0 reason=\"no-historical-guid-match\" "
               L"newKey=\"%s\" historicalGuids=%llu",
               liveEntry.key.c_str(),
               static_cast<unsigned long long>(historicalGuidKeys.size()));
        return false;
    }

    if (matchingIndices.size() != 1) {
        Wh_Log(L"TRAYKEEPER_CANONICAL_IDENTITY_MIGRATION "
               L"migrated=0 reason=\"multiple-historical-guid-matches\" "
               L"newKey=\"%s\" candidates=%llu",
               liveEntry.key.c_str(),
               static_cast<unsigned long long>(matchingIndices.size()));
        return false;
    }

    const std::size_t matchingIndex = matchingIndices.front();
    const std::wstring oldKey = g_canonicalOrder[matchingIndex];
    g_canonicalOrder[matchingIndex] = liveEntry.key;
    const bool persisted = PersistCanonicalOrderLocked();
    if (!persisted) {
        g_canonicalOrder[matchingIndex] = oldKey;
    }

    Wh_Log(L"TRAYKEEPER_CANONICAL_IDENTITY_MIGRATION "
           L"migrated=%d source=historical-package-guid "
           L"canonicalIndex=%llu oldKey=\"%s\" newKey=\"%s\" persisted=%d",
           persisted ? 1 : 0,
           static_cast<unsigned long long>(matchingIndex),
           oldKey.c_str(), liveEntry.key.c_str(), persisted ? 1 : 0);
    return persisted;
}

void TryMigrateCanonicalIdentityForLiveKey(
    const std::wstring& liveKey
) {
    if (liveKey.empty()) {
        return;
    }

    LogicalSnapshotEntry liveEntry;
    liveEntry.key = liveKey;
    liveEntry.unique = true;

    std::lock_guard<std::mutex> lock(g_canonicalMutex);
    MigrateGuidCanonicalKeyToPackageFamilyLocked(liveEntry);
}
bool LoadCanonicalOrderLocked() {
    g_persistedCanonicalOrder.clear();
    std::vector<wchar_t> buffer(
        kMaximumStoredOrderChars,
        L'\0'
    );

    const std::size_t length =
        Wh_GetStringValue(
            kCanonicalOrderValueName,
            buffer.data(),
            buffer.size()
        );

    if (
        length ==
        0
    ) {
        return false;
    }

    const std::wstring serialized(
        buffer.data(),
        length
    );

    const std::wstring expectedPrefix =
        std::wstring(
            kCanonicalStorageHeader
        ) +
        L'\n';

    if (
        serialized.size() <
            expectedPrefix.size() ||
        serialized.compare(
            0,
            expectedPrefix.size(),
            expectedPrefix
        ) !=
            0
    ) {
        return false;
    }

    std::vector<std::wstring> loaded;

    std::size_t lineStart =
        expectedPrefix.size();

    while (
        lineStart <
        serialized.size()
    ) {
        const std::size_t lineEnd =
            serialized.find(
                L'\n',
                lineStart
            );

        const std::size_t end =
            lineEnd ==
                    std::wstring::npos
                ? serialized.size()
                : lineEnd;

        const std::wstring key =
            serialized.substr(
                lineStart,
                end -
                    lineStart
            );

        if (
            !key.empty() &&
            std::find(
                loaded.begin(),
                loaded.end(),
                key
            ) ==
                loaded.end()
        ) {
            loaded.push_back(
                key
            );
        }

        if (
            lineEnd ==
            std::wstring::npos
        ) {
            break;
        }

        lineStart =
            lineEnd +
            1;
    }

    if (
        loaded.empty()
    ) {
        return false;
    }

    g_canonicalOrder =
        std::move(
            loaded
        );
    g_persistedCanonicalOrder = g_canonicalOrder;

    return true;
}

unsigned int MergeLiveKeysLocked(
    const std::vector<LogicalSnapshotEntry>& logicalSnapshot
) {
    unsigned int added =
        0;

    for (
        const LogicalSnapshotEntry& entry :
        logicalSnapshot
    ) {
        if (
            !entry.unique ||
            entry.key.empty()
        ) {
            continue;
        }

        MigrateGuidCanonicalKeyToPackageFamilyLocked(entry);

        if (
            ContainsCanonicalKeyLocked(
                entry.key
            )
        ) {
            Wh_Log(L"TRAYKEEPER_DIAG_CANONICAL_MERGE_ITEM identity=%llu key=\"%s\" candidateSource=UIOrderList action=already-present canonicalSource=unchanged",
                   static_cast<unsigned long long>(entry.identity),
                   entry.key.c_str());
            continue;
        }

        g_canonicalOrder.push_back(
            entry.key
        );

        Wh_Log(L"TRAYKEEPER_DIAG_CANONICAL_MERGE_ITEM identity=%llu key=\"%s\" candidateSource=UIOrderList action=appended canonicalSource=UIOrderList-merge",
               static_cast<unsigned long long>(entry.identity),
               entry.key.c_str());

        added++;
    }

    return added;
}

void InitializeCanonicalState() {
    const UIOrderSnapshot snapshot =
        CaptureUIOrderSnapshot();

    if (
        !snapshot.valid
    ) {
        Wh_Log(
            L"TRAYKEEPER_CANONICAL_INIT_SKIPPED "
            L"reason=\"invalid-ui-order\" "
            L"status=%ld",
            snapshot.status
        );

        return;
    }

    const std::vector<LogicalSnapshotEntry>
        logicalSnapshot =
            BuildLogicalSnapshot(
                snapshot
            );

    std::lock_guard<std::mutex> lock(
        g_canonicalMutex
    );

    const bool loaded =
        LoadCanonicalOrderLocked();

    g_canonicalLoadedFromStorage =
        loaded;

    if (loaded) {
        for (std::size_t index = 0; index < g_canonicalOrder.size(); ++index) {
            Wh_Log(L"TRAYKEEPER_DIAG_CANONICAL_SOURCE index=%llu key=\"%s\" source=V200",
                   static_cast<unsigned long long>(index),
                   g_canonicalOrder[index].c_str());
        }
    }

    if (
        !loaded
    ) {
        g_canonicalOrder.clear();

        MergeLiveKeysLocked(
            logicalSnapshot
        );

        const bool persisted =
            !g_canonicalOrder.empty() &&
            PersistCanonicalOrderLocked();
        if (!persisted) {
            g_canonicalOrder = g_persistedCanonicalOrder;
        }

        Wh_Log(
            L"TRAYKEEPER_CANONICAL_INIT "
            L"loaded=0 "
            L"uiOrderEntries=%llu "
            L"canonicalEntries=%llu "
            L"persisted=%d",
            static_cast<unsigned long long>(
                snapshot.entries.size()
            ),
            static_cast<unsigned long long>(
                g_canonicalOrder.size()
            ),
            persisted
                ? 1
                : 0
        );

        return;
    }

    const unsigned int merged =
        MergeLiveKeysLocked(
            logicalSnapshot
        );

    bool persisted =
        true;

    if (
        merged !=
        0
    ) {
        persisted =
            PersistCanonicalOrderLocked();
    }
    if (!persisted) {
        g_canonicalOrder = g_persistedCanonicalOrder;
    }

    Wh_Log(
        L"TRAYKEEPER_CANONICAL_LOAD "
        L"loaded=1 "
        L"uiOrderEntries=%llu "
        L"canonicalEntries=%llu "
        L"newLiveKeys=%u "
        L"persisted=%d",
        static_cast<unsigned long long>(
            snapshot.entries.size()
        ),
        static_cast<unsigned long long>(
            g_canonicalOrder.size()
        ),
        merged,
        persisted
            ? 1
            : 0
    );
}

std::vector<std::uint64_t>
WithoutIdentity(
    const std::vector<std::uint64_t>& values,
    std::uint64_t identity
) {
    std::vector<std::uint64_t> result;

    result.reserve(
        values.size()
    );

    for (
        std::uint64_t value :
        values
    ) {
        if (
            value !=
            identity
        ) {
            result.push_back(
                value
            );
        }
    }

    return result;
}

std::uint64_t FindSingleMovedIdentity(
    const UIOrderSnapshot& before,
    const UIOrderSnapshot& after
) {
    if (
        !before.valid ||
        !after.valid ||
        before.entries.size() !=
            after.entries.size() ||
        before.entries ==
            after.entries
    ) {
        return 0;
    }

    std::uint64_t selected =
        0;

    unsigned int matches =
        0;

    for (
        std::uint64_t candidate :
        before.entries
    ) {
        const auto beforePosition =
            std::find(
                before.entries.begin(),
                before.entries.end(),
                candidate
            );

        const auto afterPosition =
            std::find(
                after.entries.begin(),
                after.entries.end(),
                candidate
            );

        if (
            afterPosition ==
            after.entries.end()
        ) {
            return 0;
        }

        if (
            std::distance(
                before.entries.begin(),
                beforePosition
            ) ==
            std::distance(
                after.entries.begin(),
                afterPosition
            )
        ) {
            continue;
        }

        const std::vector<std::uint64_t>
            beforeWithout =
                WithoutIdentity(
                    before.entries,
                    candidate
                );

        const std::vector<std::uint64_t>
            afterWithout =
                WithoutIdentity(
                    after.entries,
                    candidate
                );

        if (
            beforeWithout ==
            afterWithout
        ) {
            selected =
                candidate;

            matches++;
        }
    }

    return
        matches ==
                1
            ? selected
            : 0;
}

const LogicalSnapshotEntry*
FindLogicalEntry(
    const std::vector<LogicalSnapshotEntry>& entries,
    std::uint64_t identity
) {
    for (
        const LogicalSnapshotEntry& entry :
        entries
    ) {
        if (
            entry.identity ==
            identity
        ) {
            return
                &entry;
        }
    }

    return nullptr;
}

void LogManualRegistryEvidence(
    std::uint64_t identity,
    const std::vector<LogicalSnapshotEntry>& liveRegistrations,
    const LogicalSnapshotEntry* movedEntry
) {
    try {
        const std::wstring subkey = MakeTrayEntrySubkey(identity);
        const std::wstring registryPath = L"HKCU\\" + subkey;
        const std::wstring executablePath =
            QueryStringValue(subkey, L"ExecutablePath");
        const std::wstring appUserModelId =
            QueryStringValue(subkey, L"AppUserModelID");
        DWORD uid = 0;
        const bool hasUid = QueryDwordValue(subkey, L"UID", &uid);
        std::wstring iconGuid;
        const bool hasIconGuid = QueryIconGuid(subkey, &iconGuid);
        const std::wstring logicalKey = movedEntry ? movedEntry->key : L"";
        unsigned int logicalKeyOccurrences = 0;
        if (!logicalKey.empty()) {
            for (const LogicalSnapshotEntry& entry : liveRegistrations) {
                if (entry.key == logicalKey) logicalKeyOccurrences++;
            }
        }

        const std::wstring escapedRegistryPath = EscapeDiagnosticField(registryPath);
        const std::wstring escapedExecutablePath = EscapeDiagnosticField(
            executablePath.empty() ? L"<missing>" : executablePath);
        const std::wstring escapedAppUserModelId = EscapeDiagnosticField(
            appUserModelId.empty() ? L"<missing>" : appUserModelId);
        const std::wstring escapedIconGuid = EscapeDiagnosticField(
            hasIconGuid ? iconGuid : L"<missing>");
        const std::wstring escapedLogicalKey = EscapeDiagnosticField(
            logicalKey.empty() ? L"<empty>" : logicalKey);
        const std::wstring uidText = hasUid ? std::to_wstring(uid) : L"<missing>";

        Wh_Log(L"TRAYKEEPER_DIAG_MANUAL_REGISTRY_EVIDENCE "
               L"identity=%llu registryPath=\"%s\" executablePath=\"%s\" "
               L"uid=%s iconGuid=\"%s\" appUserModelId=\"%s\" "
               L"logicalKey=\"%s\" logicalKeyEmpty=%d logicalKeyUnique=%d "
               L"logicalKeyOccurrences=%u",
               static_cast<unsigned long long>(identity),
               escapedRegistryPath.c_str(), escapedExecutablePath.c_str(),
               uidText.c_str(), escapedIconGuid.c_str(),
               escapedAppUserModelId.c_str(), escapedLogicalKey.c_str(),
               logicalKey.empty() ? 1 : 0,
               !logicalKey.empty() && logicalKeyOccurrences == 1 ? 1 : 0,
               logicalKeyOccurrences);
    } catch (...) {
        Wh_Log(L"TRAYKEEPER_DIAG_MANUAL_REGISTRY_EVIDENCE "
               L"identity=%llu observationFailed=1",
               static_cast<unsigned long long>(identity));
    }
}

void RecordLearningSkip(
    const wchar_t* reason,
    std::uint64_t identity,
    const wchar_t* identitySource
) {
    const unsigned long long skipped =
        g_skippedLearningCount.fetch_add(
            1,
            std::memory_order_relaxed
        ) +
        1;

    Wh_Log(
        L"TRAYKEEPER_MANUAL_LEARN_SKIPPED "
        L"skip=%llu "
        L"reason=\"%s\" "
        L"identity=%llu "
        L"identitySource=%s",
        skipped,
        reason,
        static_cast<unsigned long long>(
            identity
        ),
        identitySource
            ? identitySource
            : L"unknown"
    );
}

void LearnManualMove(
    const UIOrderSnapshot& after,
    std::uint64_t movedIdentity,
    const wchar_t* identitySource,
    int location,
    unsigned int requestedIndex
) {
    if (
        movedIdentity ==
        0
    ) {
        RecordLearningSkip(
            L"moved-identity-not-resolved",
            0,
            identitySource
        );

        return;
    }

    const std::vector<LogicalSnapshotEntry>
        logicalAfter =
            BuildLogicalSnapshot(
                after
            );

    const LogicalSnapshotEntry* movedEntry =
        FindLogicalEntry(
            logicalAfter,
            movedIdentity
        );

    if (identitySource && std::wcscmp(identitySource, L"registry-diff") == 0) {
        LogManualRegistryEvidence(movedIdentity, logicalAfter, movedEntry);
    }

    if (
        !movedEntry ||
        !movedEntry->unique ||
        movedEntry->key.empty()
    ) {
        RecordLearningSkip(
            L"logical-identity-not-unique",
            movedIdentity,
            identitySource
        );

        return;
    }

    std::size_t movedIndex =
        logicalAfter.size();

    for (
        std::size_t index = 0;
        index <
            logicalAfter.size();
        index++
    ) {
        if (
            logicalAfter[index].identity ==
            movedIdentity
        ) {
            movedIndex =
                index;

            break;
        }
    }

    if (
        movedIndex ==
        logicalAfter.size()
    ) {
        RecordLearningSkip(
            L"moved-identity-not-in-logical-snapshot",
            movedIdentity,
            identitySource
        );

        return;
    }

    std::wstring precedingKey;
    std::wstring followingKey;

    for (
        std::size_t index = movedIndex;
        index >
            0;
        index--
    ) {
        const LogicalSnapshotEntry& candidate =
            logicalAfter[
                index -
                1
            ];

        if (
            candidate.unique &&
            !candidate.key.empty()
        ) {
            precedingKey =
                candidate.key;

            break;
        }
    }

    for (
        std::size_t index =
            movedIndex +
            1;
        index <
            logicalAfter.size();
        index++
    ) {
        const LogicalSnapshotEntry& candidate =
            logicalAfter[index];

        if (
            candidate.unique &&
            !candidate.key.empty()
        ) {
            followingKey =
                candidate.key;

            break;
        }
    }

    if (
        precedingKey.empty() &&
        followingKey.empty()
    ) {
        RecordLearningSkip(
            L"no-reliable-logical-neighbor",
            movedIdentity,
            identitySource
        );

        return;
    }

    std::lock_guard<std::mutex> lock(
        g_canonicalMutex
    );

    MergeLiveKeysLocked(
        logicalAfter
    );

    auto movedIterator =
        std::find(
            g_canonicalOrder.begin(),
            g_canonicalOrder.end(),
            movedEntry->key
        );

    if (
        movedIterator !=
        g_canonicalOrder.end()
    ) {
        g_canonicalOrder.erase(
            movedIterator
        );
    }

    bool relationApplied =
        false;

    if (
        !precedingKey.empty()
    ) {
        auto precedingIterator =
            std::find(
                g_canonicalOrder.begin(),
                g_canonicalOrder.end(),
                precedingKey
            );

        if (
            precedingIterator !=
            g_canonicalOrder.end()
        ) {
            g_canonicalOrder.insert(
                std::next(
                    precedingIterator
                ),
                movedEntry->key
            );

            relationApplied =
                true;
        }
    }

    if (
        !relationApplied &&
        !followingKey.empty()
    ) {
        auto followingIterator =
            std::find(
                g_canonicalOrder.begin(),
                g_canonicalOrder.end(),
                followingKey
            );

        if (
            followingIterator !=
            g_canonicalOrder.end()
        ) {
            g_canonicalOrder.insert(
                followingIterator,
                movedEntry->key
            );

            relationApplied =
                true;
        }
    }

    if (
        !relationApplied
    ) {
        g_canonicalOrder = g_persistedCanonicalOrder;
        RecordLearningSkip(
            L"canonical-neighbor-not-found",
            movedIdentity,
            identitySource
        );

        return;
    }

    const bool persisted =
        PersistCanonicalOrderLocked();
    if (!persisted) {
        g_canonicalOrder = g_persistedCanonicalOrder;
    }

    const unsigned long long learned = persisted
        ? g_learnedMoveCount.fetch_add(
              1,
              std::memory_order_relaxed) + 1
        : 0;

    Wh_Log(
        L"TRAYKEEPER_MANUAL_MOVE_LEARNED "
        L"learned=%llu "
        L"identity=%llu "
        L"identitySource=%s "
        L"precedingFound=%d "
        L"followingFound=%d "
        L"canonicalEntries=%llu "
        L"persisted=%d "
        L"location=%d "
        L"requestedIndex=%u",
        learned,
        static_cast<unsigned long long>(
            movedIdentity
        ),
        identitySource,
        precedingKey.empty()
            ? 0
            : 1,
        followingKey.empty()
            ? 0
            : 1,
        static_cast<unsigned long long>(
            g_canonicalOrder.size()
        ),
        persisted
            ? 1
            : 0,
        location,
        requestedIndex
    );
}

enum class LiveMappingResolveResult {
    Resolved,
    Expired,
    Failed,
};

LiveMappingResolveResult ResolveLiveMapping(
    const LiveIdentityMapping& mapping,
    ComPtr<IUnknown>* resolvedIcon
) {
    if (!resolvedIcon || !mapping.weakReference ||
        !mapping.weakReference->get() || !g_notificationAreaIconInterfaceId) {
        return LiveMappingResolveResult::Failed;
    }

    IInspectable* resolvedInspectable = nullptr;
    const HRESULT resolveResult = mapping.weakReference->get()->Resolve(
        *g_notificationAreaIconInterfaceId, &resolvedInspectable);
    if (SUCCEEDED(resolveResult) && !resolvedInspectable) {
        return LiveMappingResolveResult::Expired;
    }
    if (FAILED(resolveResult) || !resolvedInspectable) {
        if (resolvedInspectable) {
            resolvedInspectable->Release();
        }
        return LiveMappingResolveResult::Failed;
    }

    ComPtr<IUnknown> strongIcon(
        reinterpret_cast<IUnknown*>(resolvedInspectable),
        kAdoptComReference);
    if (reinterpret_cast<std::uintptr_t>(resolvedInspectable) !=
        mapping.abiAddress) {
        return LiveMappingResolveResult::Expired;
    }

    *resolvedIcon = std::move(strongIcon);
    return LiveMappingResolveResult::Resolved;
}

void RemoveLiveMappingByToken(std::uint64_t instanceToken) {
    if (!instanceToken) {
        return;
    }

    LiveIdentityMapping removed;
    {
        std::lock_guard<std::mutex> lock(g_liveMappingMutex);
        const auto it = std::find_if(
            g_liveMappings.begin(), g_liveMappings.end(),
            [instanceToken](const LiveIdentityMapping& candidate) {
                return candidate.instanceToken == instanceToken;
            });
        if (it != g_liveMappings.end()) {
            removed = std::move(*it);
            g_liveMappings.erase(it);
        }
    }
    // Drop the weak-reference owner after releasing the map lock. Tokens make
    // an old prune result unable to erase a newer instance at a reused address.
}

void PruneExpiredLiveMappings() {
    std::vector<LiveIdentityMapping> snapshot;
    {
        std::lock_guard<std::mutex> lock(g_liveMappingMutex);
        snapshot = g_liveMappings;
    }

    for (const LiveIdentityMapping& candidate : snapshot) {
        ComPtr<IUnknown> resolvedIcon;
        if (ResolveLiveMapping(candidate, &resolvedIcon) ==
            LiveMappingResolveResult::Expired) {
            RemoveLiveMappingByToken(candidate.instanceToken);
        }
    }
}

void ClearLiveMappings() {
    std::vector<LiveIdentityMapping> removed;
    {
        std::lock_guard<std::mutex> lock(g_liveMappingMutex);
        removed.swap(g_liveMappings);
    }
    // Weak COM interfaces are agile (validated by the isolated live probe),
    // and their final Release must not run while holding g_liveMappingMutex.
}

std::uint64_t StoreLiveMapping(LiveIdentityMapping mapping) {
    if (!mapping.weakReference || !mapping.abiAddress ||
        !mapping.implementationAddress) {
        return 0;
    }

    mapping.instanceToken = g_nextLiveMappingToken.fetch_add(
        1, std::memory_order_relaxed) + 1;
    const std::uint64_t instanceToken = mapping.instanceToken;
    mapping.resolvedIcon.reset();
    std::vector<LiveIdentityMapping> replaced;
    {
        std::lock_guard<std::mutex> lock(g_liveMappingMutex);
        for (const LiveIdentityMapping& existing : g_liveMappings) {
            if (existing.abiAddress == mapping.abiAddress ||
                existing.implementationAddress ==
                    mapping.implementationAddress) {
                // Keep an extra owner until after erase so a COM Release cannot
                // run while the map mutex is held.
                replaced.push_back(existing);
            }
        }
        g_liveMappings.erase(
            std::remove_if(
                g_liveMappings.begin(), g_liveMappings.end(),
                [&mapping](const LiveIdentityMapping& existing) {
                    return existing.abiAddress == mapping.abiAddress ||
                           existing.implementationAddress ==
                               mapping.implementationAddress;
                }),
            g_liveMappings.end());
        g_liveMappings.push_back(std::move(mapping));
    }
    replaced.clear();
    // Avoid scanning the full table on every constructor callback. Individual
    // lookups prune their own expired entry; this bounded sweep reclaims idle
    // entries created by icons that are never looked up again.
    if ((instanceToken & 0x1F) == 0) {
        PruneExpiredLiveMappings();
    }
    return instanceToken;
}

bool LookupLiveMapping(void* abi, LiveIdentityMapping* mapping) {
    if (!abi || !mapping) {
        return false;
    }

    const std::uintptr_t abiAddress = reinterpret_cast<std::uintptr_t>(abi);

    LiveIdentityMapping candidate;
    {
        std::lock_guard<std::mutex> lock(g_liveMappingMutex);
        const auto it = std::find_if(
            g_liveMappings.begin(), g_liveMappings.end(),
            [abiAddress](const LiveIdentityMapping& current) {
                return current.abiAddress == abiAddress;
            });
        if (it == g_liveMappings.end()) {
            return false;
        }
        candidate = *it;
    }

    const LiveMappingResolveResult resolveResult =
        ResolveLiveMapping(candidate, &candidate.resolvedIcon);
    if (resolveResult != LiveMappingResolveResult::Resolved) {
        if (resolveResult == LiveMappingResolveResult::Expired) {
            RemoveLiveMappingByToken(candidate.instanceToken);
        }
        return false;
    }

    *mapping = std::move(candidate);
    return true;
}

bool LookupLiveMappingByImplementation(
    std::uintptr_t implementationAddress,
    LiveIdentityMapping* mapping
) {
    if (!implementationAddress || !mapping) {
        return false;
    }

    LiveIdentityMapping candidate;
    {
        std::lock_guard<std::mutex> lock(g_liveMappingMutex);
        const auto it = std::find_if(
            g_liveMappings.begin(), g_liveMappings.end(),
            [implementationAddress](const LiveIdentityMapping& current) {
                return current.implementationAddress == implementationAddress;
            });
        if (it == g_liveMappings.end()) {
            return false;
        }
        candidate = *it;
    }

    const LiveMappingResolveResult resolveResult =
        ResolveLiveMapping(candidate, &candidate.resolvedIcon);
    if (resolveResult != LiveMappingResolveResult::Resolved) {
        if (resolveResult == LiveMappingResolveResult::Expired) {
            RemoveLiveMappingByToken(candidate.instanceToken);
        }
        return false;
    }

    *mapping = std::move(candidate);
    return true;
}

std::vector<std::wstring>
GetCanonicalOrderSnapshot() {
    std::lock_guard<std::mutex> lock(
        g_canonicalMutex
    );

    return g_canonicalOrder;
}

void CacheTaskbarModel6(
    void* taskbarModel6
) {
    if (!taskbarModel6) {
        return;
    }

    g_taskbarModelThreadId.store(GetCurrentThreadId(),
                                 std::memory_order_release);

    void* current =
        g_taskbarModel6.load(
            std::memory_order_acquire
        );

    if (current == taskbarModel6) {
        return;
    }

    reinterpret_cast<IUnknown*>(
        taskbarModel6
    )->AddRef();

    void* previous =
        g_taskbarModel6.exchange(
            taskbarModel6,
            std::memory_order_acq_rel
        );

    if (previous) {
        reinterpret_cast<IUnknown*>(
            previous
        )->Release();
    }

    Wh_Log(
        L"TRAYKEEPER_OVERFLOW_MODEL_CAPTURED "
        L"processId=%lu "
        L"taskbarModel6=%p",
        GetCurrentProcessId(),
        taskbarModel6
    );
}

void ReleaseCachedTaskbarModel6() {
    void* taskbarModel6 =
        g_taskbarModel6.exchange(
            nullptr,
            std::memory_order_acq_rel
        );

    if (taskbarModel6) {
        reinterpret_cast<IUnknown*>(
            taskbarModel6
        )->Release();
    }
}

bool IsSameComObject(
    void* left,
    void* right
) {
    if (
        !left ||
        !right
    ) {
        return false;
    }

    IUnknown* leftUnknown =
        nullptr;

    IUnknown* rightUnknown =
        nullptr;

    static const GUID kIUnknownGuid =
    {
        0x00000000,
        0x0000,
        0x0000,
        {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}
    };
    
    const HRESULT leftResult =
        reinterpret_cast<IUnknown*>(
            left
        )->QueryInterface(
            kIUnknownGuid,
            reinterpret_cast<void**>(
                &leftUnknown
            )
        );
    
    const HRESULT rightResult =
        reinterpret_cast<IUnknown*>(
            right
        )->QueryInterface(
            kIUnknownGuid,
            reinterpret_cast<void**>(
                &rightUnknown
            )
        );

    const bool same =
        SUCCEEDED(leftResult) &&
        SUCCEEDED(rightResult) &&
        leftUnknown &&
        rightUnknown &&
        leftUnknown == rightUnknown;

    if (leftUnknown) {
        leftUnknown->Release();
    }

    if (rightUnknown) {
        rightUnknown->Release();
    }

    return same;
}

LiveOverflowSnapshot CaptureLiveOverflowSnapshot(
    void* targetAbi,
    unsigned long long diagnosticSequence = 0
) {
    LiveOverflowSnapshot snapshot;
    const ULONGLONG captureStartTick = diagnosticSequence != 0
        ? GetTickCount64() : 0;
    const auto logCaptureEnd = [&](const wchar_t* status,
                                   const wchar_t* reason,
                                   unsigned int beforeSize,
                                   unsigned int afterSize,
                                   HRESULT afterSizeResult,
                                   unsigned int getAtFailures,
                                   const unsigned int* failedIndices,
                                   unsigned int loggedFailedIndices) {
        if (diagnosticSequence == 0) {
            return;
        }

        const ULONGLONG endTick = GetTickCount64();
        Wh_Log(L"TRAYKEEPER_DIAG_OVERFLOW_CAPTURE_END sequence=%llu status=%s reason=%s beforeSize=%u afterSize=%u afterSizeResult=0x%08X getAtFailures=%u failedIndicesLogged=%u failedIndicesOmitted=%u startTick=%llu endTick=%llu elapsedMs=%llu threadId=%lu",
               diagnosticSequence, status, reason, beforeSize, afterSize,
               static_cast<unsigned int>(afterSizeResult), getAtFailures,
               loggedFailedIndices,
               getAtFailures - loggedFailedIndices,
               static_cast<unsigned long long>(captureStartTick),
               static_cast<unsigned long long>(endTick),
               static_cast<unsigned long long>(endTick - captureStartTick),
               GetCurrentThreadId());
        for (unsigned int i = 0; i < loggedFailedIndices; ++i) {
            Wh_Log(L"TRAYKEEPER_DIAG_OVERFLOW_GETAT_FAILURE sequence=%llu index=%u",
                   diagnosticSequence, failedIndices[i]);
        }
    };

    void* taskbarModel6 =
        g_taskbarModel6.load(
            std::memory_order_acquire
        );

    if (
        !taskbarModel6 ||
        !TaskbarModel_GetOverflowIcons_Original ||
        !g_notificationAreaIconVectorId
    ) {
        snapshot.failureStage = !taskbarModel6
            ? L"taskbar-model-unavailable"
            : (!TaskbarModel_GetOverflowIcons_Original
                   ? L"overflow-getter-unavailable"
                   : L"vector-interface-id-unavailable");
        logCaptureEnd(L"failed", snapshot.failureStage, snapshot.size, 0,
                      E_FAIL, 0, nullptr, 0);
        return snapshot;
    }

    void* collectionAbi =
        nullptr;

    snapshot.getterResult =
        static_cast<HRESULT>(
            TaskbarModel_GetOverflowIcons_Original(
                taskbarModel6,
                &collectionAbi
            )
        );

    if (
        FAILED(snapshot.getterResult) ||
        !collectionAbi
    ) {
        snapshot.failureStage = FAILED(snapshot.getterResult)
            ? L"overflow-getter-failed"
            : L"overflow-collection-unavailable";
        logCaptureEnd(L"failed", snapshot.failureStage, snapshot.size, 0,
                      snapshot.getterResult, 0, nullptr, 0);
        return snapshot;
    }

    void* vectorAbi =
        nullptr;

    snapshot.vectorQueryResult =
        reinterpret_cast<IUnknown*>(
            collectionAbi
        )->QueryInterface(
            *g_notificationAreaIconVectorId,
            &vectorAbi
        );

    if (
        FAILED(snapshot.vectorQueryResult) ||
        !vectorAbi
    ) {
        snapshot.failureStage = FAILED(snapshot.vectorQueryResult)
            ? L"overflow-vector-query-failed"
            : L"overflow-vector-unavailable";
        reinterpret_cast<IUnknown*>(
            collectionAbi
        )->Release();

        logCaptureEnd(L"failed", snapshot.failureStage, snapshot.size, 0,
                      snapshot.vectorQueryResult, 0, nullptr, 0);
        return snapshot;
    }

    void** vtable =
        *reinterpret_cast<void***>(
            vectorAbi
        );

    if (!vtable) {
        snapshot.failureStage = L"overflow-vector-vtable-unavailable";
        reinterpret_cast<IUnknown*>(
            vectorAbi
        )->Release();

        reinterpret_cast<IUnknown*>(
            collectionAbi
        )->Release();

        logCaptureEnd(L"failed", snapshot.failureStage, snapshot.size, 0,
                      E_FAIL, 0, nullptr, 0);
        return snapshot;
    }

    Vector_GetAt_t getAt =
        reinterpret_cast<Vector_GetAt_t>(
            vtable[6]
        );

    Vector_GetSize_t getSize =
        reinterpret_cast<Vector_GetSize_t>(
            vtable[7]
        );

    if (
        !getAt ||
        !getSize
    ) {
        snapshot.failureStage = L"overflow-vector-method-unavailable";
        reinterpret_cast<IUnknown*>(
            vectorAbi
        )->Release();

        reinterpret_cast<IUnknown*>(
            collectionAbi
        )->Release();

        logCaptureEnd(L"failed", snapshot.failureStage, snapshot.size, 0,
                      E_FAIL, 0, nullptr, 0);
        return snapshot;
    }

    snapshot.sizeResult =
        getSize(
            vectorAbi,
            &snapshot.size
        );

    if (FAILED(snapshot.sizeResult)) {
        snapshot.failureStage = L"overflow-vector-size-failed";
        reinterpret_cast<IUnknown*>(
            vectorAbi
        )->Release();

        reinterpret_cast<IUnknown*>(
            collectionAbi
        )->Release();

        logCaptureEnd(L"failed", snapshot.failureStage, snapshot.size, 0,
                      snapshot.sizeResult, 0, nullptr, 0);
        return snapshot;
    }

    snapshot.entries.reserve(
        snapshot.size
    );

    unsigned int getAtFailures = 0;
    unsigned int failedIndices[8] = {};
    unsigned int loggedFailedIndices = 0;

    for (
        unsigned int index = 0;
        index < snapshot.size;
        index++
    ) {
        LiveOverflowEntry entry;

        void* itemAbi =
            nullptr;

        const HRESULT getAtResult =
            getAt(
                vectorAbi,
                index,
                &itemAbi
            );

        entry.acquisitionResult = getAtResult;

        if (
            SUCCEEDED(getAtResult) &&
            itemAbi
        ) {
            entry.acquired = true;
            entry.itemAddress = reinterpret_cast<std::uintptr_t>(itemAbi);

            if (
                targetAbi &&
                !snapshot.targetFound &&
                IsSameComObject(
                    itemAbi,
                    targetAbi
                )
            ) {
                snapshot.targetFound =
                    true;

                snapshot.targetIndex =
                    index;
            }

            LiveIdentityMapping mapping;

            if (
                LookupLiveMapping(
                    itemAbi,
                    &mapping
                )
            ) {
                entry.mapped =
                    true;

                entry.windowsIdentity =
                    mapping.windowsIdentity;

                entry.logicalKey =
                    BuildLogicalKey(
                        mapping.windowsIdentity
                    );

                snapshot.mappedEntries++;
            }

            reinterpret_cast<IUnknown*>(
                itemAbi
            )->Release();
        } else {
            entry.acquired = false;
            if (loggedFailedIndices < ARRAYSIZE(failedIndices)) {
                failedIndices[loggedFailedIndices++] = index;
            }
            getAtFailures++;
        }

        snapshot.entries.push_back(
            std::move(entry)
        );
    }

    unsigned int afterSize = 0;
    const HRESULT afterSizeResult = getSize(vectorAbi, &afterSize);
    const bool sizeChanged = SUCCEEDED(afterSizeResult) && afterSize != snapshot.size;
    const wchar_t* captureStatus = sizeChanged
        ? L"changed-during-capture"
        : ((getAtFailures != 0 || FAILED(afterSizeResult))
               ? L"partial" : L"complete");
    snapshot.diagnosticCaptureStatus = captureStatus;
    logCaptureEnd(captureStatus, L"none", snapshot.size, afterSize,
                  afterSizeResult, getAtFailures, failedIndices,
                  loggedFailedIndices);

    for (
        std::size_t index = 0;
        index < snapshot.entries.size();
        index++
    ) {
        if (
            snapshot.entries[index]
                .logicalKey.empty()
        ) {
            continue;
        }

        unsigned int occurrences =
            0;

        for (
            const LiveOverflowEntry& candidate :
            snapshot.entries
        ) {
            if (
                candidate.logicalKey ==
                snapshot.entries[index]
                    .logicalKey
            ) {
                occurrences++;
            }
        }

        snapshot.entries[index]
            .uniqueLogical =
                occurrences == 1;
    }

    reinterpret_cast<IUnknown*>(
        vectorAbi
    )->Release();

    reinterpret_cast<IUnknown*>(
        collectionAbi
    )->Release();

    snapshot.valid =
        true;
    snapshot.failureStage = nullptr;

    if (diagnosticSequence != 0) {
        Wh_Log(L"TRAYKEEPER_DIAG_OVERFLOW_COLLECTION sequence=%llu target=%p found=%d index=%u count=%u mapped=%u",
               diagnosticSequence, targetAbi, snapshot.targetFound ? 1 : 0,
               snapshot.targetIndex, snapshot.size, snapshot.mappedEntries);
    } else {
        Wh_Log(L"TRAYKEEPER_DIAG_OVERFLOW_COLLECTION target=%p found=%d index=%u count=%u mapped=%u",
               targetAbi, snapshot.targetFound ? 1 : 0, snapshot.targetIndex,
               snapshot.size, snapshot.mappedEntries);
    }
    for (unsigned int index = 0; index < snapshot.entries.size(); index++) {
        const LiveOverflowEntry& entry = snapshot.entries[index];
        DWORD promoted = 0;
        const bool hasPromoted = entry.windowsIdentity &&
            QueryPromotedValue(entry.windowsIdentity, &promoted);
        if (diagnosticSequence != 0) {
            Wh_Log(L"TRAYKEEPER_DIAG_OVERFLOW_ITEM sequence=%llu index=%u identity=%llu mapped=%d key=\"%s\" IsPromoted=%s%lu",
                   diagnosticSequence, index,
                   static_cast<unsigned long long>(entry.windowsIdentity),
                   entry.mapped ? 1 : 0, entry.logicalKey.c_str(),
                   hasPromoted ? L"" : L"<missing>/", hasPromoted ? promoted : 0);
        } else {
            Wh_Log(L"TRAYKEEPER_DIAG_OVERFLOW_ITEM index=%u identity=%llu mapped=%d key=\"%s\" IsPromoted=%s%lu",
                   index, static_cast<unsigned long long>(entry.windowsIdentity),
                   entry.mapped ? 1 : 0, entry.logicalKey.c_str(),
                   hasPromoted ? L"" : L"<missing>/", hasPromoted ? promoted : 0);
        }
    }

    return snapshot;
}

void LogStartupIdentityCollectionDiagnostics(
    const wchar_t* collectionName,
    const std::vector<LiveOverflowEntry>& entries,
    unsigned int reportedSize,
    const wchar_t* captureStatus,
    const std::vector<LiveOverflowEntry>& allEntries,
    bool orderingCollection
) {
    unsigned int acquired = 0;
    unsigned int acquisitionFailed = 0;
    unsigned int acquiredUnmapped = 0;
    unsigned int mappedWithoutKey = 0;
    unsigned int mappedUnique = 0;
    unsigned int mappedShared = 0;

    const bool collectionComplete =
        captureStatus && std::wcscmp(captureStatus, L"complete") == 0 &&
        entries.size() == reportedSize;
    const bool allEntriesMappedAndKeyed = collectionComplete &&
        std::all_of(entries.begin(), entries.end(),
            [](const LiveOverflowEntry& entry) {
                return entry.acquired && entry.mapped &&
                       !entry.logicalKey.empty();
            });

    for (const LiveOverflowEntry& entry : entries) {
        if (!entry.acquired) {
            acquisitionFailed++;
            continue;
        }

        acquired++;
        if (!entry.mapped) {
            acquiredUnmapped++;
            continue;
        }
        if (entry.logicalKey.empty()) {
            mappedWithoutKey++;
            continue;
        }

        unsigned int occurrences = 0;
        for (const LiveOverflowEntry& candidate : allEntries) {
            if (candidate.acquired && candidate.mapped &&
                candidate.logicalKey == entry.logicalKey) {
                occurrences++;
            }
        }
        if (occurrences == 1) {
            mappedUnique++;
        } else {
            mappedShared++;
        }
    }

    Wh_Log(L"TRAYKEEPER_DIAG_STARTUP_IDENTITY_COLLECTION "
           L"collection=%s status=%s reportedCount=%u capturedCount=%llu "
           L"acquired=%u acquisitionFailed=%u acquiredUnmapped=%u "
           L"mappedWithoutKey=%u mappedUnique=%u mappedShared=%u "
           L"complete=%d orderingCollection=%d",
           collectionName,
           captureStatus ? captureStatus : L"unavailable",
           reportedSize,
           static_cast<unsigned long long>(entries.size()),
           acquired, acquisitionFailed, acquiredUnmapped,
           mappedWithoutKey, mappedUnique, mappedShared,
           collectionComplete ? 1 : 0, orderingCollection ? 1 : 0);

    for (std::size_t index = 0; index < entries.size(); ++index) {
        const LiveOverflowEntry& entry = entries[index];
        unsigned int occurrences = 0;
        if (entry.acquired && entry.mapped && !entry.logicalKey.empty()) {
            for (const LiveOverflowEntry& candidate : allEntries) {
                if (candidate.acquired && candidate.mapped &&
                    candidate.logicalKey == entry.logicalKey) {
                    occurrences++;
                }
            }
        }

        const bool keyUnique = occurrences == 1;
        unsigned int collectionOccurrences = 0;
        if (entry.acquired && entry.mapped && !entry.logicalKey.empty()) {
            for (const LiveOverflowEntry& candidate : entries) {
                if (candidate.acquired && candidate.mapped &&
                    candidate.logicalKey == entry.logicalKey) {
                    collectionOccurrences++;
                }
            }
        }
        const bool neighborKeyEligible = orderingCollection &&
                                         collectionOccurrences == 1;
        const bool neighborUsable = neighborKeyEligible &&
                                    allEntriesMappedAndKeyed &&
                                    entry.acquired && entry.mapped &&
                                    !entry.logicalKey.empty();
        const wchar_t* state = !entry.acquired
            ? L"acquisition-failed"
            : (!entry.mapped
                   ? L"acquired-unmapped"
                   : (entry.logicalKey.empty()
                          ? L"mapped-key-missing"
                          : (keyUnique ? L"mapped-unique" : L"mapped-shared")));

        Wh_Log(L"TRAYKEEPER_DIAG_STARTUP_IDENTITY_ITEM "
               L"collection=%s index=%llu state=%s acquired=%d "
               L"getAtResult=0x%08X item=%p identityKnown=%d identity=%llu "
               L"mapped=%d keyUnique=%d keyOccurrences=%u "
               L"collectionKeyOccurrences=%u neighborKeyEligible=%d "
               L"orderingNeighborUsable=%d key=\"%s\"",
               collectionName,
               static_cast<unsigned long long>(index), state,
               entry.acquired ? 1 : 0,
               static_cast<unsigned int>(entry.acquisitionResult),
               reinterpret_cast<void*>(entry.itemAddress),
               entry.windowsIdentity != 0 ? 1 : 0,
               static_cast<unsigned long long>(entry.windowsIdentity),
               entry.mapped ? 1 : 0,
               keyUnique ? 1 : 0, occurrences,
               collectionOccurrences,
               neighborKeyEligible ? 1 : 0, neighborUsable ? 1 : 0,
               entry.logicalKey.c_str());

        if (occurrences > 1) {
            Wh_Log(L"TRAYKEEPER_DIAG_STARTUP_SHARED_KEY "
                   L"collection=%s key=\"%s\" occurrenceIndex=%llu "
                   L"occurrences=%u windowsIdentity=%llu "
                   L"collectionKeyOccurrences=%u neighborKeyEligible=%d "
                   L"orderingNeighborUsable=%d",
                   collectionName, entry.logicalKey.c_str(),
                   static_cast<unsigned long long>(index), occurrences,
                   static_cast<unsigned long long>(entry.windowsIdentity),
                   collectionOccurrences,
                   neighborKeyEligible ? 1 : 0, neighborUsable ? 1 : 0);
        }
    }
}

bool TrySettleStartupIdentityCapture(
    unsigned long long captureSequence,
    const wchar_t* visibleStatus,
    unsigned int visibleSize,
    const std::vector<LiveOverflowEntry>& visibleEntries,
    const LiveOverflowSnapshot& overflow
) {
    std::lock_guard<std::mutex> lock(g_startupIdentityCaptureMutex);
    if (g_startupIdentityDiagnosticsLogged.load(std::memory_order_acquire)) {
        return true;
    }

    const ULONGLONG now = GetTickCount64();
    if (!g_startupIdentityCaptureClockStarted) {
        g_startupIdentityCaptureStartTick = now;
        g_startupIdentityCaptureClockStarted = true;
    }
    const ULONGLONG elapsed = now - g_startupIdentityCaptureStartTick;
    const bool visibleComplete = visibleStatus &&
        std::wcscmp(visibleStatus, L"complete") == 0 &&
        visibleEntries.size() == visibleSize;
    const bool overflowComplete = overflow.valid &&
        overflow.diagnosticCaptureStatus &&
        std::wcscmp(overflow.diagnosticCaptureStatus, L"complete") == 0 &&
        overflow.entries.size() == overflow.size;
    const bool bothComplete = visibleComplete && overflowComplete;
    const std::size_t totalEntries = visibleEntries.size() +
                                     overflow.entries.size();

    if (!bothComplete) {
        g_startupIdentitySamplesRemainedEmpty = false;
        g_startupIdentityStableSampleCount = 0;
        g_startupIdentityPreviousSignature.clear();
    } else if (totalEntries == 0) {
        g_startupIdentityStableSampleCount = 0;
        g_startupIdentityPreviousSignature.clear();
        if (elapsed >= kStartupIdentityEmptyWaitMs &&
            g_startupIdentitySamplesRemainedEmpty) {
            Wh_Log(L"TRAYKEEPER_DIAG_STARTUP_IDENTITY_CAPTURE_SETTLED "
                   L"sequence=%llu status=empty-unconfirmed waitMs=%llu "
                   L"visibleCount=0 overflowCount=0",
                   captureSequence, static_cast<unsigned long long>(elapsed));
            g_startupIdentityDiagnosticsLogged.store(
                true, std::memory_order_release);
            return true;
        }
    } else {
        g_startupIdentitySamplesRemainedEmpty = false;
        std::wstring signature = L"V" + std::to_wstring(visibleSize) + L":";
        const auto appendEntries = [&signature](
            const std::vector<LiveOverflowEntry>& entries) {
            for (const LiveOverflowEntry& entry : entries) {
                signature += entry.acquired ? L"1," : L"0,";
                signature += entry.mapped ? L"1," : L"0,";
                signature += std::to_wstring(
                    entry.itemAddress);
                signature += L":";
                signature += std::to_wstring(entry.windowsIdentity);
                signature += L":";
                signature += entry.logicalKey;
                signature += L";";
            }
        };
        appendEntries(visibleEntries);
        signature += L"O" + std::to_wstring(overflow.size) + L":";
        appendEntries(overflow.entries);

        if (signature == g_startupIdentityPreviousSignature) {
            ++g_startupIdentityStableSampleCount;
        } else {
            g_startupIdentityPreviousSignature = std::move(signature);
            g_startupIdentityStableSampleCount = 1;
        }
        if (g_startupIdentityStableSampleCount >=
            kStartupIdentityStableSamples) {
            Wh_Log(L"TRAYKEEPER_DIAG_STARTUP_IDENTITY_CAPTURE_SETTLED "
                   L"sequence=%llu status=populated-complete-consecutive "
                   L"samples=%u elapsedMs=%llu visibleCount=%u overflowCount=%u",
                   captureSequence, g_startupIdentityStableSampleCount,
                   static_cast<unsigned long long>(elapsed), visibleSize,
                   overflow.size);
            g_startupIdentityDiagnosticsLogged.store(
                true, std::memory_order_release);
            return true;
        }
    }

    Wh_Log(L"TRAYKEEPER_DIAG_STARTUP_IDENTITY_CAPTURE_PENDING "
           L"sequence=%llu visibleStatus=%s visibleCount=%u "
           L"overflowStatus=%s overflowCount=%u stableSamples=%u "
           L"waitMs=%llu",
           captureSequence, visibleStatus ? visibleStatus : L"unavailable",
           visibleSize,
           overflow.valid && overflow.diagnosticCaptureStatus
               ? overflow.diagnosticCaptureStatus : L"failed",
           overflow.size, g_startupIdentityStableSampleCount,
           static_cast<unsigned long long>(elapsed));
    return false;
}

LiveVisibleMembership CaptureLiveVisibleMembership(
    void* targetAbi
) {
    LiveVisibleMembership membership;
    void* taskbarModel6 = g_taskbarModel6.load(std::memory_order_acquire);
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_BEGIN target=%p "
           L"cachedModelInterface6=%p visibleGetterInterface3=%p "
           L"vectorIid=%p threadId=%lu",
           targetAbi, taskbarModel6,
           TaskbarModel_GetVisibleIcons_Original,
           g_notificationAreaIconVectorId, GetCurrentThreadId());
    if (!taskbarModel6 || !TaskbarModel_GetVisibleIcons_Original ||
        !g_taskbarModel3InterfaceId || !g_notificationAreaIconVectorId) {
        membership.failureStage = !taskbarModel6
            ? L"taskbar-model-unavailable"
            : (!TaskbarModel_GetVisibleIcons_Original
                   ? L"visible-getter-unavailable"
                   : (!g_taskbarModel3InterfaceId
                          ? L"taskbar-model3-interface-id-unavailable"
                          : L"vector-interface-id-unavailable"));
        Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_UNAVAILABLE stage=%s",
               membership.failureStage);
        return membership;
    }

    void* taskbarModel3 = nullptr;
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_MODEL3_QUERY_BEGIN model6=%p iid=%p",
           taskbarModel6, g_taskbarModel3InterfaceId);
    const HRESULT model3QueryResult =
        reinterpret_cast<IUnknown*>(taskbarModel6)->QueryInterface(
            *g_taskbarModel3InterfaceId, &taskbarModel3);
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_MODEL3_QUERY_END result=0x%08X "
           L"model3=%p",
           static_cast<unsigned int>(model3QueryResult), taskbarModel3);
    if (FAILED(model3QueryResult) || !taskbarModel3) {
        membership.failureStage = FAILED(model3QueryResult)
            ? L"taskbar-model3-query-failed"
            : L"taskbar-model3-interface-unavailable";
        return membership;
    }

    void* collectionAbi = nullptr;
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_GETTER_CALL_BEGIN "
           L"queriedModelInterface3=%p getterInterface3=%p",
           taskbarModel3, TaskbarModel_GetVisibleIcons_Original);
    const HRESULT getterResult = static_cast<HRESULT>(
        TaskbarModel_GetVisibleIcons_Original(taskbarModel3, &collectionAbi));
    reinterpret_cast<IUnknown*>(taskbarModel3)->Release();
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_GETTER_CALL_END "
           L"result=0x%08X collection=%p",
           static_cast<unsigned int>(getterResult), collectionAbi);
    if (FAILED(getterResult) || !collectionAbi) {
        membership.failureStage = FAILED(getterResult)
            ? L"visible-getter-failed"
            : L"visible-collection-unavailable";
        return membership;
    }

    void* vectorAbi = nullptr;
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_VECTOR_QUERY_BEGIN "
           L"collection=%p vectorIid=%p",
           collectionAbi, g_notificationAreaIconVectorId);
    const HRESULT vectorQueryResult =
        reinterpret_cast<IUnknown*>(collectionAbi)->QueryInterface(
            *g_notificationAreaIconVectorId, &vectorAbi);
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_VECTOR_QUERY_END "
           L"result=0x%08X vector=%p",
           static_cast<unsigned int>(vectorQueryResult), vectorAbi);
    if (FAILED(vectorQueryResult) || !vectorAbi) {
        membership.failureStage = FAILED(vectorQueryResult)
            ? L"visible-vector-query-failed"
            : L"visible-vector-unavailable";
        reinterpret_cast<IUnknown*>(collectionAbi)->Release();
        return membership;
    }

    void** vtable = *reinterpret_cast<void***>(vectorAbi);
    if (!vtable) {
        membership.failureStage = L"visible-vector-vtable-unavailable";
        reinterpret_cast<IUnknown*>(vectorAbi)->Release();
        reinterpret_cast<IUnknown*>(collectionAbi)->Release();
        return membership;
    }

    const auto getAt = reinterpret_cast<Vector_GetAt_t>(vtable[6]);
    const auto getSize = reinterpret_cast<Vector_GetSize_t>(vtable[7]);
    if (!getAt || !getSize) {
        membership.failureStage = L"visible-vector-method-unavailable";
        reinterpret_cast<IUnknown*>(vectorAbi)->Release();
        reinterpret_cast<IUnknown*>(collectionAbi)->Release();
        return membership;
    }

    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_SIZE_CALL_BEGIN vector=%p",
           vectorAbi);
    const HRESULT sizeResult = getSize(vectorAbi, &membership.size);
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_SIZE_CALL_END "
           L"result=0x%08X size=%u",
           static_cast<unsigned int>(sizeResult), membership.size);
    if (FAILED(sizeResult)) {
        membership.failureStage = L"visible-vector-size-failed";
        reinterpret_cast<IUnknown*>(vectorAbi)->Release();
        reinterpret_cast<IUnknown*>(collectionAbi)->Release();
        return membership;
    }

    for (unsigned int index = 0; index < membership.size; index++) {
        void* itemAbi = nullptr;
        const HRESULT itemResult = getAt(vectorAbi, index, &itemAbi);
        if (SUCCEEDED(itemResult) && itemAbi) {
            Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_ITEM "
                   L"index=%u item=%p result=0x%08X target=%p",
                   index, itemAbi, static_cast<unsigned int>(itemResult),
                   targetAbi);
            const bool sameTarget = targetAbi &&
                IsSameComObject(itemAbi, targetAbi);
            LiveIdentityMapping itemMapping;
            if (LookupLiveMapping(itemAbi, &itemMapping)) {
                membership.logicalKeys.push_back(
                    BuildLogicalKey(itemMapping.windowsIdentity));
            } else {
                membership.logicalKeys.emplace_back();
            }
            if (sameTarget) {
                membership.targetFound = true;
                membership.targetIndex = index;
                Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_TARGET_FOUND "
                       L"index=%u item=%p",
                       index, itemAbi);
            }
            reinterpret_cast<IUnknown*>(itemAbi)->Release();
        }
    }

    reinterpret_cast<IUnknown*>(vectorAbi)->Release();
    reinterpret_cast<IUnknown*>(collectionAbi)->Release();
    membership.valid = true;
    membership.failureStage = nullptr;
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_SNAPSHOT_END valid=1 found=%d "
           L"index=%u count=%u",
           membership.targetFound ? 1 : 0, membership.targetIndex,
           membership.size);
    return membership;
}

bool FindUniqueOverflowIndexForKey(
    const LiveOverflowSnapshot& snapshot,
    const std::wstring& key,
    unsigned int* index
) {
    if (
        !snapshot.valid ||
        key.empty() ||
        !index
    ) {
        return false;
    }

    for (
        unsigned int current = 0;
        current < snapshot.entries.size();
        current++
    ) {
        const LiveOverflowEntry& entry =
            snapshot.entries[current];

        if (
            entry.uniqueLogical &&
            entry.logicalKey == key
        ) {
            *index =
                current;

            return true;
        }
    }

    return false;
}

unsigned int CountOverflowLogicalKey(
    const LiveOverflowSnapshot& snapshot,
    const std::wstring& key
) {
    if (
        !snapshot.valid ||
        key.empty()
    ) {
        return 0;
    }

    unsigned int count =
        0;

    for (
        const LiveOverflowEntry& entry :
        snapshot.entries
    ) {
        if (entry.logicalKey == key) {
            count++;
        }
    }

    return count;
}

bool IsCanonicalRelationSatisfied(
    unsigned int targetIndex,
    bool precedingFound,
    unsigned int precedingIndex,
    bool followingFound,
    unsigned int followingIndex
) {
    if (
        precedingFound &&
        followingFound
    ) {
        return
            precedingIndex <
                targetIndex &&
            targetIndex <
                followingIndex;
    }

    if (
        precedingFound
    ) {
        return
            precedingIndex <
            targetIndex;
    }

    if (
        followingFound
    ) {
        return
            targetIndex <
            followingIndex;
    }

    return false;
}
unsigned int ClampVectorIndex(
    unsigned int index,
    unsigned int size
) {
    if (size == 0) {
        return 0;
    }

    if (index >= size) {
        return size - 1;
    }

    return index;
}

unsigned int CalculateImmediatelyAfterIndex(
    unsigned int anchorIndex,
    unsigned int targetIndex,
    unsigned int size
) {
    const unsigned int desiredIndex =
        targetIndex < anchorIndex
            ? anchorIndex
            : anchorIndex + 1;

    return
        ClampVectorIndex(
            desiredIndex,
            size
        );
}

unsigned int CalculateImmediatelyBeforeIndex(
    unsigned int anchorIndex,
    unsigned int targetIndex,
    unsigned int size
) {
    const unsigned int desiredIndex =
        targetIndex < anchorIndex
            ? anchorIndex - 1
            : anchorIndex;

    return
        ClampVectorIndex(
            desiredIndex,
            size
        );
}

bool AppendNewCanonicalKeyAtEnd(
    const std::wstring& targetKey,
    bool* persisted
) {
    if (
        targetKey.empty()
    ) {
        return false;
    }

    std::lock_guard<std::mutex> lock(
        g_canonicalMutex
    );

    if (
        ContainsCanonicalKeyLocked(
            targetKey
        )
    ) {
        if (persisted) {
            *persisted =
                true;
        }

        return true;
    }

    g_canonicalOrder.push_back(
        targetKey
    );

    const bool writeSucceeded =
        PersistCanonicalOrderLocked();
    if (!writeSucceeded) {
        g_canonicalOrder = g_persistedCanonicalOrder;
    }

    if (persisted) {
        *persisted =
            writeSucceeded;
    }

    return writeSucceeded;
}

bool ReplaceCanonicalKeyAtIndex(
    std::size_t index,
    const std::wstring& expectedKey,
    const std::wstring& replacementKey
) {
    std::lock_guard<std::mutex> lock(g_canonicalMutex);
    if (index >= g_canonicalOrder.size() ||
        g_canonicalOrder[index] != expectedKey ||
        replacementKey.empty()) {
        return false;
    }
    for (std::size_t i = 0; i < g_canonicalOrder.size(); i++) {
        if (i != index && g_canonicalOrder[i] == replacementKey) {
            Wh_Log(L"TRAYKEEPER_UPDATE_IDENTITY_REJECT reason=target-key-already-present index=%llu key=\"%s\"",
                   static_cast<unsigned long long>(index),
                   replacementKey.c_str());
            return false;
        }
    }
    g_canonicalOrder[index] = replacementKey;
    if (PersistCanonicalOrderLocked()) return true;
    g_canonicalOrder[index] = expectedKey;
    return false;
}

enum class PriorPackagedVersionLookupResult {
    NoPriorVersion,
    UniquePriorVersion,
    Rejected
};

bool ParseNumericDottedVersion(
    const std::wstring& value,
    std::vector<unsigned int>* parts
) {
    if (!parts || !IsNumericDottedVersionCore(value)) {
        return false;
    }

    parts->clear();
    unsigned long long current = 0;
    bool digitSeen = false;
    for (wchar_t character : value) {
        if (character >= L'0' && character <= L'9') {
            current = current * 10 + static_cast<unsigned int>(character - L'0');
            if (current > 0xFFFFFFFFULL) {
                parts->clear();
                return false;
            }
            digitSeen = true;
        } else if (character == L'.' && digitSeen) {
            parts->push_back(static_cast<unsigned int>(current));
            current = 0;
            digitSeen = false;
        } else {
            parts->clear();
            return false;
        }
    }
    if (!digitSeen) {
        parts->clear();
        return false;
    }
    parts->push_back(static_cast<unsigned int>(current));
    return parts->size() >= 2;
}

std::wstring BuildWindowsAppsGuidContinuityPath(
    const std::wstring& executablePath,
    std::vector<unsigned int>* packageVersion
) {
    if (packageVersion) {
        packageVersion->clear();
    }

    std::wstring path =
        ToLower(
            NormalizeSlashes(
                executablePath
            )
        );

    if (path.empty()) {
        return L"";
    }

    const std::wstring marker =
        L"\\windowsapps\\";

    const std::size_t markerIndex =
        path.find(
            marker
        );

    if (markerIndex == std::wstring::npos) {
        return L"";
    }

    const std::size_t packageStart =
        markerIndex +
        marker.size();

    const std::size_t packageEnd =
        path.find(
            L'\\',
            packageStart
        );

    if (
        packageEnd == std::wstring::npos ||
        packageEnd <= packageStart
    ) {
        return L"";
    }

    std::wstring package =
        path.substr(
            packageStart,
            packageEnd - packageStart
        );

    bool versionNormalized = false;

    std::size_t separator =
        package.find(L'_');

    while (separator != std::wstring::npos) {
        const std::size_t nextSeparator =
            package.find(
                L'_',
                separator + 1
            );

        if (nextSeparator == std::wstring::npos) {
            break;
        }

        const std::wstring candidate =
            package.substr(
                separator + 1,
                nextSeparator - separator - 1
            );

        std::vector<unsigned int> parsedVersion;

        if (
            ParseNumericDottedVersion(
                candidate,
                &parsedVersion
            )
        ) {
            package.replace(
                separator + 1,
                candidate.size(),
                L"<version>"
            );

            if (packageVersion) {
                *packageVersion =
                    std::move(parsedVersion);
            }

            versionNormalized = true;
            break;
        }

        separator =
            nextSeparator;
    }

    if (!versionNormalized) {
        return L"";
    }

    path.replace(
        packageStart,
        packageEnd - packageStart,
        package
    );

    return path;
}



bool QueryBinaryValue(
    const std::wstring& subkey,
    const wchar_t* valueName,
    std::vector<BYTE>* value
) {
    if (!value) {
        return false;
    }

    value->clear();

    DWORD registryType =
        REG_NONE;

    DWORD requiredBytes =
        0;

    LONG status =
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.c_str(),
            valueName,
            RRF_RT_REG_BINARY,
            &registryType,
            nullptr,
            &requiredBytes
        );

    if (
        status !=
            ERROR_SUCCESS ||
        registryType !=
            REG_BINARY ||
        requiredBytes ==
            0
    ) {
        return false;
    }

    value->resize(
        requiredBytes
    );

    DWORD actualBytes =
        requiredBytes;

    status =
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.c_str(),
            valueName,
            RRF_RT_REG_BINARY,
            &registryType,
            value->data(),
            &actualBytes
        );

    if (
        status !=
            ERROR_SUCCESS ||
        actualBytes ==
            0
    ) {
        value->clear();
        return false;
    }

    value->resize(
        actualBytes
    );

    return true;
}

std::wstring NormalizeContinuityTooltip(
    std::wstring value
) {
    std::size_t first =
        0;

    while (
        first <
            value.size() &&
        std::iswspace(
            value[first]
        )
    ) {
        first++;
    }

    std::size_t last =
        value.size();

    while (
        last >
            first &&
        std::iswspace(
            value[last - 1]
        )
    ) {
        last--;
    }

    return
        ToLower(
            value.substr(
                first,
                last - first
            )
        );
}

void RememberPackageIdentity(
    const std::wstring& key, const std::wstring& path,
    const std::vector<BYTE>& snapshot
) {
    if ((key.compare(0, 5, L"guid:") != 0 && key.compare(0, 4, L"uid:") != 0) ||
        key.size() > 2048 ||
        path.find_first_of(L"\r\n") != std::wstring::npos || path.size() > 32768 ||
        snapshot.empty() || snapshot.size() > 32768) {
        return;
    }
    std::wstring value = L"TOR_PACKAGE_V1\n" + path + L"\n";
    constexpr wchar_t hex[] = L"0123456789abcdef";
    for (BYTE byte : snapshot) {
        value += hex[byte >> 4];
        value += hex[byte & 15];
    }
    std::lock_guard<std::mutex> lock(g_packageHistoryMutex);
    auto found = std::find_if(g_packageHistory.begin(), g_packageHistory.end(),
        [&](const auto& entry) { return entry.first == key; });
    if (found != g_packageHistory.end() && found->second == value) {
        return;
    }
    if (Wh_SetStringValue((L"PackageIdentityV1." + key).c_str(), value.c_str())) {
        if (found != g_packageHistory.end()) {
            found->second = std::move(value);
        } else {
            if (g_packageHistory.size() == 128) {
                g_packageHistory.erase(g_packageHistory.begin());
            }
            g_packageHistory.emplace_back(key, std::move(value));
        }
    }
}

bool LoadPackageIdentity(
    const std::wstring& key, ContinuityIdentityMetadata* metadata
) {
    const bool guid = key.compare(0, 5, L"guid:") == 0;
    if (!metadata || (!guid && key.compare(0, 4, L"uid:") != 0) || key.size() > 2048) {
        return false;
    }
    std::wstring value;
    {
        std::lock_guard<std::mutex> lock(g_packageHistoryMutex);
        const auto found = std::find_if(g_packageHistory.begin(), g_packageHistory.end(),
            [&](const auto& entry) { return entry.first == key; });
        if (found != g_packageHistory.end()) {
            value = found->second;
        } else {
            std::vector<wchar_t> buffer(kPackageHistoryChars);
            const auto length = Wh_GetStringValue(
                (L"PackageIdentityV1." + key).c_str(), buffer.data(), buffer.size());
            if (length == 0 || length >= buffer.size()) {
                return false;
            }
            value.assign(buffer.data(), length);
        }
    }
    const std::wstring header = L"TOR_PACKAGE_V1\n";
    const auto separator = value.find(L'\n', header.size());
    if (value.compare(0, header.size(), header) != 0 || separator == std::wstring::npos ||
        separator - header.size() > 32768) {
        return false;
    }
    ContinuityIdentityMetadata parsed;
    const auto executablePath = value.substr(header.size(), separator - header.size());
    parsed.normalizedExecutablePath = BuildWindowsAppsGuidContinuityPath(
        executablePath, &parsed.packageVersion);
    const auto count = value.size() - separator - 1;
    if (parsed.normalizedExecutablePath.empty() || count == 0 || count > 65536 || count % 2) {
        return false;
    }
    constexpr wchar_t hex[] = L"0123456789abcdef";
    for (auto index = separator + 1; index < value.size(); index += 2) {
        const auto high = std::find(hex, hex + 16, value[index]);
        const auto low = std::find(hex, hex + 16, value[index + 1]);
        if (high == hex + 16 || low == hex + 16) {
            return false;
        }
        parsed.iconSnapshot.push_back(static_cast<BYTE>(((high - hex) << 4) | (low - hex)));
    }
    parsed.guidBacked = guid;
    if (!guid) {
        const auto marker = key.find(L"|path:");
        if (marker == std::wstring::npos || marker == 4) {
            return false;
        }
        std::uint64_t uid = 0;
        for (std::size_t index = 4; index < marker; ++index) {
            if (key[index] < L'0' || key[index] > L'9' || uid > 429496729u) {
                return false;
            }
            uid = uid * 10 + (key[index] - L'0');
        }
        if (uid > 4294967295ULL) {
            return false;
        }
        if (key != L"uid:" + std::to_wstring(uid) + L"|path:" +
                   BuildVersionNormalizedPath(executablePath)) {
            return false;
        }
        parsed.uid = static_cast<DWORD>(uid);
        parsed.normalizedExecutablePath.erase(
            0, parsed.normalizedExecutablePath.find(L"\\windowsapps\\"));
    }
    *metadata = std::move(parsed);
    return true;
}

bool BuildContinuityIdentityMetadata(
    std::uint64_t identity,
    ContinuityIdentityMetadata* metadata
) {
    if (!metadata) {
        return false;
    }

    *metadata =
        ContinuityIdentityMetadata{};

    const std::wstring subkey =
        MakeTrayEntrySubkey(
            identity
        );

    std::wstring iconGuid;

    const bool hasGuid =
        QueryIconGuid(
            subkey,
            &iconGuid
        );

    if (hasGuid) {
        const auto executablePath = QueryStringValue(subkey, L"ExecutablePath");
        metadata->normalizedExecutablePath =
            BuildWindowsAppsGuidContinuityPath(
                executablePath,
                &metadata->packageVersion
            );

        if (
            metadata->normalizedExecutablePath.empty()
        ) {
            return false;
        }

        if (
            !QueryBinaryValue(
                subkey,
                L"IconSnapshot",
                &metadata->iconSnapshot
            )
        ) {
            return false;
        }

        metadata->guidBacked =
            true;

        RememberPackageIdentity(L"guid:" + iconGuid, executablePath,
                                metadata->iconSnapshot);

        return true;
    }

    if (
        !QueryDwordValue(
            subkey,
            L"UID",
            &metadata->uid
        )
    ) {
        return false;
    }

    metadata->tooltip =
        NormalizeContinuityTooltip(
            QueryStringValue(
                subkey,
                L"InitialTooltip"
            )
        );

    metadata->normalizedExecutablePath =
        BuildWindowsAppsGuidContinuityPath(
            QueryStringValue(subkey, L"ExecutablePath"),
            &metadata->packageVersion
        );
    const std::size_t marker =
        metadata->normalizedExecutablePath.find(L"\\windowsapps\\");
    if (marker != std::wstring::npos) {
        metadata->normalizedExecutablePath.erase(0, marker);
    }
    if (metadata->tooltip.empty() && metadata->normalizedExecutablePath.empty()) {
        return false;
    }

    if (
        !QueryBinaryValue(
            subkey,
            L"IconSnapshot",
            &metadata->iconSnapshot
        )
    ) {
        return false;
    }

    if (!metadata->normalizedExecutablePath.empty()) {
        const auto path = QueryStringValue(subkey, L"ExecutablePath");
        RememberPackageIdentity(
            L"uid:" + std::to_wstring(metadata->uid) + L"|path:" +
                BuildVersionNormalizedPath(path), path, metadata->iconSnapshot
        );
    }

    return true;
}

bool ContinuityIdentityMatches(
    const ContinuityIdentityMetadata& left,
    const ContinuityIdentityMetadata& right
) {
    if (left.guidBacked || right.guidBacked) {
        const auto leftMarker = left.normalizedExecutablePath.find(L"\\windowsapps\\");
        const auto rightMarker = right.normalizedExecutablePath.find(L"\\windowsapps\\");
        return leftMarker != std::wstring::npos && rightMarker != std::wstring::npos &&
            left.normalizedExecutablePath.substr(leftMarker) ==
                right.normalizedExecutablePath.substr(rightMarker) &&
            (left.soleVersionIcon || right.soleVersionIcon ||
             (!left.iconSnapshot.empty() && left.iconSnapshot == right.iconSnapshot));
    }
    // Package family, executable and UID identify a packaged icon; its artwork can change on update.
    const auto leftPackage = left.normalizedExecutablePath.find(L"\\windowsapps\\");
    const auto rightPackage = right.normalizedExecutablePath.find(L"\\windowsapps\\");
    if (leftPackage != std::wstring::npos && rightPackage != std::wstring::npos) {
        return left.uid == right.uid &&
            left.normalizedExecutablePath.substr(leftPackage) ==
                right.normalizedExecutablePath.substr(rightPackage);
    }
    if (left.tooltip.empty() || right.tooltip.empty()) {
        return !left.normalizedExecutablePath.empty() &&
            left.normalizedExecutablePath == right.normalizedExecutablePath &&
            left.uid == right.uid && left.iconSnapshot == right.iconSnapshot;
    }

    return
        left.uid ==
            right.uid &&
        left.tooltip ==
            right.tooltip &&
        left.iconSnapshot ==
            right.iconSnapshot;
}

std::wstring VolatileUidPath(const std::wstring& key) {
    const auto marker = key.find(L"|path:");
    if (key.compare(0, 4, L"uid:") != 0 || marker == std::wstring::npos ||
        key.size() > 2048 || key.find(L"\\windowsapps\\", marker) != std::wstring::npos) {
        return L"";
    }
    return key.substr(marker + 6);
}

std::wstring HexBytes(const std::vector<BYTE>& bytes) {
    constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring value;
    for (BYTE byte : bytes) {
        value += hex[byte >> 4];
        value += hex[byte & 15];
    }
    return value;
}

std::wstring LoadVolatileUidRecord(const std::wstring& path) {
    std::lock_guard<std::mutex> lock(g_volatileUidMutex);
    const auto found = std::find_if(g_volatileUidHistory.begin(), g_volatileUidHistory.end(),
        [&](const auto& entry) { return entry.first == path; });
    if (found != g_volatileUidHistory.end()) {
        return found->second;
    }
    std::vector<wchar_t> buffer(kPackageHistoryChars);
    const auto length = Wh_GetStringValue(
        (L"VolatileUidV1." + path).c_str(), buffer.data(), buffer.size());
    return length == 0 || length >= buffer.size() ? L"" : std::wstring(buffer.data(), length);
}

void RememberVolatileUidKey(std::uint64_t identity, const std::wstring& key) {
    const auto path = VolatileUidPath(key);
    std::vector<BYTE> snapshot;
    if (path.empty() ||
        !QueryBinaryValue(MakeTrayEntrySubkey(identity), L"IconSnapshot", &snapshot) ||
        snapshot.size() > 32768) {
        return;
    }
    std::wstring value = L"TOR_VOLATILE_UID_V1\n" + key + L"\n" + HexBytes(snapshot);
    if (LoadVolatileUidRecord(path) == value ||
        !Wh_SetStringValue((L"VolatileUidV1." + path).c_str(), value.c_str())) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_volatileUidMutex);
    auto found = std::find_if(g_volatileUidHistory.begin(), g_volatileUidHistory.end(),
        [&](const auto& entry) { return entry.first == path; });
    if (found != g_volatileUidHistory.end()) {
        found->second = std::move(value);
        return;
    }
    if (g_volatileUidHistory.size() == 128) {
        g_volatileUidHistory.erase(g_volatileUidHistory.begin());
    }
    g_volatileUidHistory.emplace_back(path, std::move(value));
}

bool FindVolatileUidPredecessor(
    std::uint64_t identity, const std::wstring& key,
    const std::vector<std::wstring>& canonical, std::wstring* predecessor
) {
    const auto path = VolatileUidPath(key);
    std::vector<BYTE> snapshot;
    if (path.empty() || std::find(canonical.begin(), canonical.end(), key) != canonical.end() ||
        !QueryBinaryValue(MakeTrayEntrySubkey(identity), L"IconSnapshot", &snapshot)) {
        return false;
    }
    const std::wstring header = L"TOR_VOLATILE_UID_V1\n";
    const auto value = LoadVolatileUidRecord(path);
    const auto separator = value.find(L'\n', header.size());
    if (value.compare(0, header.size(), header) != 0 || separator == std::wstring::npos) {
        return false;
    }
    const auto stored = value.substr(header.size(), separator - header.size());
    if (stored == key || VolatileUidPath(stored) != path ||
        value.substr(separator + 1) != HexBytes(snapshot) ||
        std::find(canonical.begin(), canonical.end(), stored) == canonical.end()) {
        return false;
    }
    *predecessor = stored;
    return true;
}

int CompareVersionParts(
    const std::vector<unsigned int>& left,
    const std::vector<unsigned int>& right
) {
    const std::size_t count =
        std::max(
            left.size(),
            right.size()
        );

    for (std::size_t index = 0; index < count; index++) {
        const unsigned int leftPart =
            index < left.size()
                ? left[index]
                : 0;

        const unsigned int rightPart =
            index < right.size()
                ? right[index]
                : 0;

        if (leftPart < rightPart) {
            return -1;
        }

        if (leftPart > rightPart) {
            return 1;
        }
    }

    return 0;
}

bool ContinuityGroupContainsKey(
    const ContinuityGroupAnalysis& group,
    const std::wstring& key
) {
    return
        std::find(
            group.keys.begin(),
            group.keys.end(),
            key
        ) !=
        group.keys.end();
}

bool FindGuidContinuityPredecessorFromRegistry(
    const ContinuityIdentityMetadata& targetMetadata,
    const std::wstring& targetKey,
    const std::vector<std::wstring>& canonicalSnapshot,
    std::uint64_t* predecessorIdentity,
    std::wstring* predecessorKey
) {
    if (
        !targetMetadata.guidBacked ||
        targetMetadata.packageVersion.empty() ||
        targetKey.empty() ||
        !predecessorIdentity ||
        !predecessorKey
    ) {
        return false;
    }

    *predecessorIdentity = 0;
    predecessorKey->clear();

    HKEY settingsKey = nullptr;

    const LONG openStatus =
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            kNotifyIconSettingsPath,
            0,
            KEY_READ,
            &settingsKey
        );

    if (openStatus != ERROR_SUCCESS) {
        return false;
    }

    bool found = false;
    bool ambiguous = false;
    unsigned int registryEntries = 0;
    unsigned int metadataMatches = 0;
    unsigned int canonicalMatches = 0;
    unsigned int eligibleMatches = 0;

    std::uint64_t selectedIdentity = 0;
    std::wstring selectedKey;
    std::vector<unsigned int> selectedVersion;

    DWORD enumerationIndex = 0;

    for (;;) {
        wchar_t subkeyName[64]{};
        DWORD subkeyNameLength =
            ARRAYSIZE(subkeyName);

        const LONG enumerationStatus =
            RegEnumKeyExW(
                settingsKey,
                enumerationIndex,
                subkeyName,
                &subkeyNameLength,
                nullptr,
                nullptr,
                nullptr,
                nullptr
            );

        if (
            enumerationStatus ==
            ERROR_NO_MORE_ITEMS
        ) {
            break;
        }

        enumerationIndex++;

        if (
            enumerationStatus !=
            ERROR_SUCCESS
        ) {
            continue;
        }

        if (
            subkeyNameLength >=
            ARRAYSIZE(subkeyName)
        ) {
            continue;
        }

        subkeyName[subkeyNameLength] =
            L'\0';

        wchar_t* parseEnd = nullptr;

        const unsigned long long parsedIdentity =
            std::wcstoull(
                subkeyName,
                &parseEnd,
                10
            );

        if (
            parsedIdentity == 0 ||
            !parseEnd ||
            *parseEnd != L'\0'
        ) {
            continue;
        }

        const std::uint64_t candidateIdentity =
            static_cast<std::uint64_t>(
                parsedIdentity
            );

        registryEntries++;
        ContinuityIdentityMetadata candidateMetadata;

        if (
            !BuildContinuityIdentityMetadata(
                candidateIdentity,
                &candidateMetadata
            ) ||
            !candidateMetadata.guidBacked ||
            candidateMetadata.packageVersion.empty() ||
            !ContinuityIdentityMatches(
                targetMetadata,
                candidateMetadata
            )
        ) {
            continue;
        }

        metadataMatches++;
        const std::wstring candidateKey =
            BuildLogicalKey(
                candidateIdentity
            );

        if (
            candidateKey.empty() ||
            candidateKey == targetKey ||
            std::find(
                canonicalSnapshot.begin(),
                canonicalSnapshot.end(),
                candidateKey
            ) == canonicalSnapshot.end()
        ) {
            continue;
        }

        canonicalMatches++;
        const int relativeToTarget =
            CompareVersionParts(
                candidateMetadata.packageVersion,
                targetMetadata.packageVersion
            );

        if (relativeToTarget > 0) {
            continue;
        }

        eligibleMatches++;
        if (!found) {
            found = true;
            ambiguous = false;

            selectedIdentity =
                candidateIdentity;

            selectedKey =
                candidateKey;

            selectedVersion =
                candidateMetadata.packageVersion;

            continue;
        }

        const int relativeToSelected =
            CompareVersionParts(
                candidateMetadata.packageVersion,
                selectedVersion
            );

        if (relativeToSelected > 0) {
            ambiguous = false;

            selectedIdentity =
                candidateIdentity;

            selectedKey =
                candidateKey;

            selectedVersion =
                candidateMetadata.packageVersion;
        }
        else if (
            relativeToSelected == 0 &&
            candidateKey != selectedKey
        ) {
            ambiguous = true;
        }
    }

    RegCloseKey(
        settingsKey
    );

    if (
        !found ||
        ambiguous
    ) {
        TOR_LOG(
            L"TRAY_ORDER_LOCK_GUID_PREDECESSOR_REJECTED "
            L"reason=%s targetKey=\"%s\" "
            L"registryEntries=%u metadataMatches=%u "
            L"canonicalMatches=%u eligibleMatches=%u",
            ambiguous ? L"ambiguous" : L"no-match",
            targetKey.c_str(),
            registryEntries,
            metadataMatches,
            canonicalMatches,
            eligibleMatches
        );
        return false;
    }

    *predecessorIdentity =
        selectedIdentity;

    *predecessorKey =
        selectedKey;

    return true;
}

bool IsSolePackageIconForVersion(
    std::uint64_t identity, const ContinuityIdentityMetadata& metadata
) {
    const auto marker = metadata.normalizedExecutablePath.find(L"\\windowsapps\\");
    if (marker == std::wstring::npos || metadata.packageVersion.empty()) {
        return false;
    }
    const auto family = metadata.normalizedExecutablePath.substr(marker);
    HKEY settingsKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kNotifyIconSettingsPath, 0, KEY_READ,
                      &settingsKey) != ERROR_SUCCESS) {
        return false;
    }
    const std::wstring self = MakeTrayEntrySubkey(identity);
    unsigned int siblings = 0;
    bool selfFound = false;
    for (DWORD index = 0;; ++index) {
        wchar_t name[64]{};
        DWORD length = ARRAYSIZE(name);
        const LONG status = RegEnumKeyExW(settingsKey, index, name, &length,
                                          nullptr, nullptr, nullptr, nullptr);
        if (status == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (status != ERROR_SUCCESS) {
            siblings = 2;
            break;
        }
        std::vector<unsigned int> version;
        const auto path = BuildWindowsAppsGuidContinuityPath(
            QueryStringValue(name, L"ExecutablePath"), &version);
        const auto candidateMarker = path.find(L"\\windowsapps\\");
        if (candidateMarker == std::wstring::npos || version != metadata.packageVersion ||
            path.substr(candidateMarker) != family) {
            continue;
        }
        ++siblings;
        selfFound = selfFound || self == name;
    }
    RegCloseKey(settingsKey);
    return siblings == 1 && selfFound;
}

bool FindWindowsAppsUidCanonicalPredecessor(
    std::uint64_t targetIdentity,
    const std::wstring& targetKey,
    const std::vector<std::wstring>& canonical,
    std::wstring* predecessorKey,
    bool* ambiguousResult = nullptr
) {
    if (ambiguousResult) {
        *ambiguousResult = false;
    }
    if (!predecessorKey || targetKey.empty() ||
        std::find(canonical.begin(), canonical.end(), targetKey) !=
            canonical.end()) {
        return false;
    }

    const std::wstring subkey = MakeTrayEntrySubkey(targetIdentity);
    DWORD uid = 0;

    std::wstring guid;
    const bool guidTarget = QueryIconGuid(subkey, &guid);
    if (!guidTarget && !QueryDwordValue(subkey, L"UID", &uid)) {
        return false;
    }

    std::vector<unsigned int> targetVersion;
    std::wstring family = BuildWindowsAppsGuidContinuityPath(
        QueryStringValue(subkey, L"ExecutablePath"), &targetVersion
    );

    if (family.empty() || targetVersion.empty()) {
        return false;
    }

    family.erase(0, family.find(L"\\windowsapps\\"));

    const std::wstring prefix =
        L"uid:" + std::to_wstring(uid) + L"|path:";

    std::wstring bestKey;
    std::vector<unsigned int> bestVersion;
    bool ambiguous = false;
    std::wstring selectedUidPrefix;

    for (const std::wstring& key : canonical) {
        const auto pathMarker = key.find(L"|path:");
        if (key.compare(0, 4, L"uid:") != 0 || pathMarker == std::wstring::npos ||
            (!guidTarget && key.compare(0, prefix.size(), prefix) != 0)) {
            continue;
        }

        std::vector<unsigned int> version;
        std::wstring candidateFamily =
            BuildWindowsAppsGuidContinuityPath(
                key.substr(pathMarker + 6), &version
            );

        if (!candidateFamily.empty()) {
            candidateFamily.erase(0, candidateFamily.find(L"\\windowsapps\\"));
        }

        if (candidateFamily != family || version.empty() ||
            CompareVersionParts(version, targetVersion) > 0) {
            continue;
        }

        // A GUID has no UID to disambiguate multiple tray icons in one package.
        const std::wstring uidPrefix = key.substr(0, pathMarker);
        if (guidTarget && !selectedUidPrefix.empty() && uidPrefix != selectedUidPrefix) {
            if (ambiguousResult) {
                *ambiguousResult = true;
            }
            return false;
        }
        selectedUidPrefix = uidPrefix;

        const int comparison = bestKey.empty()
            ? 1
            : CompareVersionParts(version, bestVersion);

        if (comparison > 0) {
            bestKey = key;
            bestVersion = std::move(version);
            ambiguous = false;
        } else if (comparison == 0) {
            ambiguous = true;
        }
    }

    if (bestKey.empty() || ambiguous) {
        if (ambiguousResult) {
            *ambiguousResult = ambiguous;
        }
        return false;
    }

    *predecessorKey = bestKey;

    TOR_LOG(
        L"TRAY_ORDER_LOCK_UID_CANONICAL_PREDECESSOR "
        L"windowsIdentity=%llu predecessorKey=\"%s\" targetKey=\"%s\"",
        static_cast<unsigned long long>(targetIdentity),
        predecessorKey->c_str(), targetKey.c_str()
    );

    return true;
}

bool AnalyzePackageRollback(
    const ContinuityIdentityMetadata& target,
    const std::wstring& targetKey,
    const std::vector<LogicalSnapshotEntry>& logical,
    const std::vector<std::wstring>& canonical,
    ContinuityGroupAnalysis* analysis
) {
    const auto targetMarker = target.normalizedExecutablePath.find(L"\\windowsapps\\");
    if (targetMarker == std::wstring::npos || target.packageVersion.empty() ||
        std::find(canonical.begin(), canonical.end(), targetKey) != canonical.end()) {
        return false;
    }
    const auto family = target.normalizedExecutablePath.substr(targetMarker);
    std::size_t familyMembers = 0;
    std::size_t selectedIndex = canonical.size();
    bool matchingRollback = false;
    std::wstring selectedKey;
    std::uint64_t selectedIdentity = 0;
    for (std::size_t index = 0; index < canonical.size(); ++index) {
        const auto& key = canonical[index];
        if (key.compare(0, 5, L"guid:") != 0 && key.compare(0, 4, L"uid:") != 0) {
            continue;
        }
        if (key.compare(0, 4, L"uid:") == 0) {
            const auto pathMarker = key.find(L"|path:");
            const auto path = pathMarker == std::wstring::npos ? L"" :
                BuildWindowsAppsGuidContinuityPath(key.substr(pathMarker + 6), nullptr);
            const auto marker = path.find(L"\\windowsapps\\");
            if (marker == std::wstring::npos || path.substr(marker) != family) {
                continue;
            }
        }
        ContinuityIdentityMetadata candidate;
        bool complete = false;
        bool seen = false;
        std::uint64_t identity = 0;
        for (const auto& entry : logical) {
            if (entry.key == key) {
                const bool unique = !seen && entry.unique;
                seen = true;
                complete = unique && BuildContinuityIdentityMetadata(entry.identity, &candidate);
                identity = entry.identity;
            }
        }
        if (!seen) {
            complete = LoadPackageIdentity(key, &candidate);
        }
        auto candidatePath = candidate.normalizedExecutablePath;
        if (candidatePath.empty() && key.compare(0, 4, L"uid:") == 0) {
            const auto pathMarker = key.find(L"|path:");
            if (pathMarker != std::wstring::npos) {
                candidatePath = BuildWindowsAppsGuidContinuityPath(
                    key.substr(pathMarker + 6), nullptr);
            }
        }
        const auto marker = candidatePath.find(L"\\windowsapps\\");
        if (marker == std::wstring::npos || candidatePath.substr(marker) != family) {
            continue;
        }
        ++familyMembers;
        if (complete && ContinuityIdentityMatches(target, candidate) &&
            CompareVersionParts(candidate.packageVersion, target.packageVersion) > 0) {
            matchingRollback = true;
            selectedKey = key;
            selectedIdentity = identity;
            selectedIndex = index;
        }
    }
    if (!matchingRollback) {
        return false;
    }
    // Version order cannot identify the last preferred position during a rollback.
    // Require one fully verified package identity, rather than choosing a version.
    analysis->ambiguous = familyMembers != 1;
    if (!analysis->ambiguous) {
        analysis->identities = {selectedIdentity};
        analysis->keys = {selectedKey};
        analysis->metadataConfirmed = true;
        analysis->canonicalMembers = 1;
        analysis->earliestCanonicalIndex = selectedIndex;
        analysis->earliestCanonicalIdentity = selectedIdentity;
        analysis->earliestCanonicalKey = selectedKey;
    }
    return true;
}

bool FindCachedPackageGuidAnchor(
    const ContinuityIdentityMetadata& target,
    const std::wstring& targetKey,
    const std::vector<std::wstring>& canonical,
    std::wstring* predecessor,
    bool* ambiguous
) {
    *ambiguous = false;
    if (std::find(canonical.begin(), canonical.end(), targetKey) != canonical.end()) {
        return false;
    }
    std::vector<unsigned int> bestVersion;
    bool bestMatches = false;
    const auto targetMarker = target.normalizedExecutablePath.find(L"\\windowsapps\\");
    if (targetMarker == std::wstring::npos) {
        return false;
    }
    predecessor->clear();
    for (const auto& key : canonical) {
        ContinuityIdentityMetadata candidate;
        if (key.compare(0, 5, L"guid:") != 0 ||
            !LoadPackageIdentity(key, &candidate) ||
            CompareVersionParts(candidate.packageVersion, target.packageVersion) > 0) {
            continue;
        }
        const auto marker = candidate.normalizedExecutablePath.find(L"\\windowsapps\\");
        if (marker == std::wstring::npos ||
            candidate.normalizedExecutablePath.substr(marker) !=
                target.normalizedExecutablePath.substr(targetMarker)) {
            continue;
        }
        const int comparison = predecessor->empty() ? 1 :
            CompareVersionParts(candidate.packageVersion, bestVersion);
        if (comparison > 0) {
            *predecessor = key;
            bestVersion = candidate.packageVersion;
            bestMatches = ContinuityIdentityMatches(target, candidate);
            *ambiguous = false;
        } else if (comparison == 0) {
            *ambiguous = true;
        }
    }
    *ambiguous = *ambiguous || (!predecessor->empty() && !bestMatches);
    return !predecessor->empty() && !*ambiguous;
}

bool FindWindowsAppsGuidAnchorForUid(
    const ContinuityIdentityMetadata& target,
    const std::wstring& targetKey,
    const std::vector<LogicalSnapshotEntry>& logical,
    const std::vector<std::wstring>& canonical,
    ContinuityGroupAnalysis* analysis
) {
    if (target.guidBacked || target.normalizedExecutablePath.empty() ||
        target.packageVersion.empty() ||
        std::find(canonical.begin(), canonical.end(), targetKey) != canonical.end()) {
        return false;
    }

    const std::wstring uidPrefix = L"uid:" + std::to_wstring(target.uid) + L"|path:";
    std::vector<unsigned int> bestVersion;
    std::size_t bestIndex = canonical.size();
    std::uint64_t bestIdentity = 0;
    bool bestGuid = false;
    bool ambiguous = false;
    bool otherUid = false;
    for (std::size_t index = 0; index < canonical.size(); ++index) {
        const auto& key = canonical[index];
        std::vector<unsigned int> version;
        std::uint64_t identity = 0;
        bool guid = key.compare(0, 5, L"guid:") == 0;
        bool unique = true;
        if (guid) {
            for (const auto& entry : logical) {
                if (entry.key != key) {
                    continue;
                }
                ContinuityIdentityMetadata candidate;
                const bool complete =
                    BuildContinuityIdentityMetadata(entry.identity, &candidate);
                const auto marker = candidate.normalizedExecutablePath.find(L"\\windowsapps\\");
                if (marker != std::wstring::npos &&
                    candidate.normalizedExecutablePath.substr(marker) ==
                        target.normalizedExecutablePath) {
                    unique = unique && entry.unique && identity == 0 && complete &&
                        candidate.guidBacked && ContinuityIdentityMatches(target, candidate);
                    version = candidate.packageVersion;
                    identity = entry.identity;
                }
            }
            if (identity == 0) {
                ContinuityIdentityMetadata candidate;
                if (LoadPackageIdentity(key, &candidate) &&
                    ContinuityIdentityMatches(target, candidate)) {
                    version = candidate.packageVersion;
                }
            }
        } else if (key.compare(0, 4, L"uid:") == 0) {
            const auto pathMarker = key.find(L"|path:");
            if (pathMarker == std::wstring::npos) {
                continue;
            }
            auto family = BuildWindowsAppsGuidContinuityPath(
                key.substr(pathMarker + 6), &version);
            const auto marker = family.find(L"\\windowsapps\\");
            if (marker == std::wstring::npos ||
                family.substr(marker) != target.normalizedExecutablePath) {
                continue;
            }
            if (key.compare(0, uidPrefix.size(), uidPrefix) != 0) {
                if (!version.empty() && CompareVersionParts(version, target.packageVersion) <= 0) {
                    otherUid = true;
                }
                continue;
            }
        }
        if (version.empty() || CompareVersionParts(version, target.packageVersion) > 0) {
            continue;
        }
        const int comparison = bestIndex == canonical.size()
            ? 1 : CompareVersionParts(version, bestVersion);
        if (comparison > 0) {
            bestIndex = index;
            bestVersion = version;
            bestIdentity = identity;
            bestGuid = guid;
            ambiguous = !unique;
        } else if (comparison == 0) {
            ambiguous = true;
            if (guid) {
                bestGuid = true;
                bestIndex = index;
            }
        }
    }
    if (!bestGuid) {
        return false;
    }
    ambiguous = ambiguous || otherUid;
    analysis->ambiguous = ambiguous;
    if (!ambiguous) {
        analysis->identities = {bestIdentity};
        analysis->keys = {canonical[bestIndex]};
        analysis->canonicalMembers = 1;
        analysis->earliestCanonicalIndex = bestIndex;
        analysis->earliestCanonicalIdentity = bestIdentity;
        analysis->earliestCanonicalKey = canonical[bestIndex];
        analysis->metadataConfirmed = true;
    }
    TOR_LOG(
        L"TRAY_ORDER_LOCK_GUID_TO_UID_CANDIDATE "
        L"ambiguous=%d predecessorKey=\"%s\" targetKey=\"%s\"",
        ambiguous ? 1 : 0, canonical[bestIndex].c_str(), targetKey.c_str()
    );
    return true;
}

bool AnalyzeContinuityGroup(
    std::uint64_t targetIdentity,
    const std::wstring& targetKey,
    const std::vector<LogicalSnapshotEntry>& logicalSnapshot,
    const std::vector<std::wstring>& canonicalSnapshot,
    ContinuityGroupAnalysis* analysis
) {
    if (
        targetIdentity == 0 ||
        targetKey.empty() ||
        !analysis
    ) {
        return false;
    }

    *analysis =
        ContinuityGroupAnalysis{};

    ContinuityIdentityMetadata targetMetadata;

    if (
        !BuildContinuityIdentityMetadata(
            targetIdentity,
            &targetMetadata
        )
    ) {
        return false;
    }
    targetMetadata.soleVersionIcon =
        IsSolePackageIconForVersion(targetIdentity, targetMetadata);

    if (AnalyzePackageRollback(targetMetadata, targetKey, logicalSnapshot,
                               canonicalSnapshot, analysis)) {
        if (!analysis->ambiguous) {
            analysis->identities.push_back(targetIdentity);
            analysis->keys.push_back(targetKey);
        }
        return true;
    }

    if (!targetMetadata.guidBacked) {
        if (FindWindowsAppsGuidAnchorForUid(
                targetMetadata, targetKey, logicalSnapshot, canonicalSnapshot,
                analysis)) {
            if (!analysis->ambiguous) {
                analysis->identities.push_back(targetIdentity);
                analysis->keys.push_back(targetKey);
            }
            return true;
        }
        std::wstring predecessor;
        bool ambiguous = false;
        FindWindowsAppsUidCanonicalPredecessor(
            targetIdentity, targetKey, canonicalSnapshot, &predecessor,
            &ambiguous
        );
        if (ambiguous) {
            analysis->ambiguous = true;
            return true;
        }
    }

    if (targetMetadata.guidBacked) {
        std::uint64_t predecessorIdentity = 0;
        std::wstring predecessorKey;

        if (
            !FindGuidContinuityPredecessorFromRegistry(
                targetMetadata,
                targetKey,
                canonicalSnapshot,
                &predecessorIdentity,
                &predecessorKey
            )
        ) {
            bool ambiguous = false;
            if (!FindCachedPackageGuidAnchor(
                    targetMetadata, targetKey, canonicalSnapshot,
                    &predecessorKey, &ambiguous) &&
                (ambiguous || !FindWindowsAppsUidCanonicalPredecessor(
                    targetIdentity, targetKey, canonicalSnapshot,
                    &predecessorKey, &ambiguous))) {
                analysis->ambiguous = ambiguous;
                return ambiguous;
            }

            for (const LogicalSnapshotEntry& entry : logicalSnapshot) {
                if (entry.key == predecessorKey) {
                    ContinuityIdentityMetadata candidate;
                    if (!entry.unique || predecessorIdentity != 0 ||
                        !BuildContinuityIdentityMetadata(entry.identity, &candidate) ||
                        !ContinuityIdentityMatches(targetMetadata, candidate)) {
                        analysis->ambiguous = true;
                        return true;
                    }
                    predecessorIdentity = entry.identity;
                }
            }
        }

        if (predecessorIdentity == 0) {
            ContinuityIdentityMetadata cached;
            if (LoadPackageIdentity(predecessorKey, &cached)) {
                if (!ContinuityIdentityMatches(targetMetadata, cached)) {
                    analysis->ambiguous = true;
                    return true;
                }
                analysis->metadataConfirmed = true;
            }
        }

        const bool targetKnown =
            std::find(
                canonicalSnapshot.begin(),
                canonicalSnapshot.end(),
                targetKey
            ) != canonicalSnapshot.end();

        TOR_LOG(
            L"TRAY_ORDER_LOCK_GUID_CONTINUITY_PREDECESSOR "
            L"windowsIdentity=%llu "
            L"targetKnown=%d "
            L"predecessorIdentity=%llu "
            L"predecessorKey=\"%s\" "
            L"targetKey=\"%s\"",
            static_cast<unsigned long long>(
                targetIdentity
            ),
            targetKnown
                ? 1
                : 0,
            static_cast<unsigned long long>(
                predecessorIdentity
            ),
            predecessorKey.c_str(),
            targetKey.c_str()
        );

        // targetKnown can be true after an earlier new-icon
        // place-at-end adoption. The registry predecessor is still
        // authoritative for continuity migration in that case.
        analysis->identities.push_back(
            targetIdentity
        );

        analysis->keys.push_back(
            targetKey
        );

        analysis->identities.push_back(
            predecessorIdentity
        );

        analysis->keys.push_back(
            predecessorKey
        );
        analysis->metadataConfirmed = analysis->metadataConfirmed ||
            predecessorIdentity != 0 || predecessorKey.compare(0, 5, L"guid:") == 0;
    }
    else if (!BuildWindowsAppsGuidContinuityPath(
                 QueryStringValue(MakeTrayEntrySubkey(targetIdentity),
                                  L"ExecutablePath"), nullptr).empty() &&
             std::find(canonicalSnapshot.begin(), canonicalSnapshot.end(),
                       targetKey) == canonicalSnapshot.end()) {
        std::wstring predecessor;
        if (!FindWindowsAppsUidCanonicalPredecessor(
                targetIdentity, targetKey, canonicalSnapshot, &predecessor)) {
            return false;
        }

        unsigned int targetMatches = 0;
        unsigned int predecessorMatches = 0;
        bool predecessorSeen = false;
        std::uint64_t predecessorIdentity = 0;
        for (const LogicalSnapshotEntry& entry : logicalSnapshot) {
            if (entry.key == predecessor) {
                predecessorSeen = true;
            }
            if (!entry.unique) {
                continue;
            }
            if (entry.identity == targetIdentity && entry.key == targetKey) {
                targetMatches++;
            }
            if (entry.key == predecessor) {
                ContinuityIdentityMetadata candidate;
                if (BuildContinuityIdentityMetadata(entry.identity, &candidate) &&
                    ContinuityIdentityMatches(targetMetadata, candidate)) {
                    predecessorMatches++;
                    predecessorIdentity = entry.identity;
                }
            }
        }
        // Keep the existing canonical-only fallback when old registry data was removed.
        bool cachedPredecessor = false;
        if (!predecessorSeen) {
            ContinuityIdentityMetadata cached;
            cachedPredecessor = LoadPackageIdentity(predecessor, &cached);
            if (cachedPredecessor && ContinuityIdentityMatches(targetMetadata, cached)) {
                predecessorMatches = 1;
                analysis->metadataConfirmed = true;
            }
        }
        const bool priorKeyOnly = !predecessorSeen && !cachedPredecessor &&
            !targetMetadata.tooltip.empty();
        if (targetMatches != 1 ||
            (predecessorMatches != 1 && !priorKeyOnly)) {
            analysis->ambiguous = true;
            return true;
        }
        analysis->identities = {targetIdentity, predecessorIdentity};
        analysis->keys = {targetKey, predecessor};
    }
    else {
        unsigned int targetMatches = 0;

        for (
            const LogicalSnapshotEntry& entry :
            logicalSnapshot
        ) {
            if (
                !entry.unique ||
                entry.key.empty()
            ) {
                continue;
            }

            ContinuityIdentityMetadata candidateMetadata;

            if (
                !BuildContinuityIdentityMetadata(
                    entry.identity,
                    &candidateMetadata
                ) ||
                candidateMetadata.guidBacked != targetMetadata.guidBacked ||
                !ContinuityIdentityMatches(
                    targetMetadata,
                    candidateMetadata
                )
            ) {
                continue;
            }

            analysis->identities.push_back(
                entry.identity
            );

            analysis->keys.push_back(
                entry.key
            );

            if (
                entry.identity ==
                    targetIdentity &&
                entry.key ==
                    targetKey
            ) {
                targetMatches++;
            }
        }

        if (targetMatches == 1 && analysis->keys.size() == 1) {
            std::wstring predecessorKey;

            if (FindWindowsAppsUidCanonicalPredecessor(
                    targetIdentity, targetKey, canonicalSnapshot,
                    &predecessorKey) ||
                FindVolatileUidPredecessor(
                    targetIdentity, targetKey, canonicalSnapshot,
                    &predecessorKey)) {
                analysis->identities.push_back(0);
                analysis->keys.push_back(predecessorKey);
            }
        }

        if (
            targetMatches != 1 ||
            analysis->keys.size() < 2
        ) {
            TOR_LOG(
                L"TRAY_ORDER_LOCK_CONTINUITY_NO_CANDIDATE "
                L"reason=\"uid-no-unique-peer\" "
                L"windowsIdentity=%llu targetMatches=%u "
                L"matchingEntries=%llu targetKey=\"%s\"",
                static_cast<unsigned long long>(targetIdentity),
                targetMatches,
                static_cast<unsigned long long>(analysis->keys.size()),
                targetKey.c_str()
            );
            *analysis =
                ContinuityGroupAnalysis{};

            return false;
        }
    }

    analysis->earliestCanonicalIndex =
        canonicalSnapshot.size();

    for (
        std::size_t index = 0;
        index < canonicalSnapshot.size();
        index++
    ) {
        const auto groupKey =
            std::find(
                analysis->keys.begin(),
                analysis->keys.end(),
                canonicalSnapshot[index]
            );

        if (
            groupKey ==
            analysis->keys.end()
        ) {
            continue;
        }

        analysis->canonicalMembers++;

        if (
            index >=
            analysis->earliestCanonicalIndex
        ) {
            continue;
        }

        analysis->earliestCanonicalIndex =
            index;

        const std::size_t groupIndex =
            static_cast<std::size_t>(
                std::distance(
                    analysis->keys.begin(),
                    groupKey
                )
            );

        analysis->earliestCanonicalKey =
            analysis->keys[groupIndex];

        analysis->earliestCanonicalIdentity =
            analysis->identities[groupIndex];
    }

    return
        analysis->canonicalMembers != 0;
}

PriorPackagedVersionLookupResult FindUniqueRegistryPriorPackagedVersion(
    std::uint64_t targetWindowsIdentity,
    const std::wstring& targetKey,
    std::uint64_t* priorWindowsIdentity,
    std::wstring* priorKey,
    DWORD* priorPromoted
) {
    if (priorWindowsIdentity) *priorWindowsIdentity = 0;
    if (priorKey) priorKey->clear();
    if (priorPromoted) *priorPromoted = 0;
    const std::wstring targetPath = QueryStringValue(
        MakeTrayEntrySubkey(targetWindowsIdentity), L"ExecutablePath");
    std::wstring targetFamily;
    std::wstring targetRelativePath;
    const ParsedPackageVersion targetVersion =
        ParsePackageVersionFromKey(targetPath);
    if (!targetVersion.valid ||
        !GetPackagePathIdentity(targetPath, &targetFamily,
                                &targetRelativePath)) {
        return PriorPackagedVersionLookupResult::Rejected;
    }
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kNotifyIconSettingsPath, 0,
            KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &root) != ERROR_SUCCESS) {
        return PriorPackagedVersionLookupResult::Rejected;
    }
    unsigned int bestCount = 0;
    bool enumerationComplete = false;
    bool evidenceComplete = true;
    ParsedPackageVersion bestVersion;
    std::uint64_t bestIdentity = 0;
    std::wstring bestKey;
    DWORD bestPromoted = 0;
    bool bestPromotedPresent = false;
    for (DWORD index = 0;; index++) {
        wchar_t name[256]{};
        DWORD length = ARRAYSIZE(name);
        const LONG enumResult = RegEnumKeyExW(
            root, index, name, &length, nullptr, nullptr, nullptr, nullptr);
        if (enumResult == ERROR_NO_MORE_ITEMS) {
            enumerationComplete = true;
            break;
        }
        if (enumResult != ERROR_SUCCESS) break;
        wchar_t* end = nullptr;
        const unsigned long long parsed = std::wcstoull(name, &end, 10);
        if (!end || *end != L'\0' || parsed == 0) continue;
        const std::uint64_t identity = static_cast<std::uint64_t>(parsed);
        if (identity == targetWindowsIdentity) continue;
        const std::wstring key = BuildLogicalKey(identity);
        std::wstring candidatePath = QueryStringValue(
            MakeTrayEntrySubkey(identity), L"ExecutablePath");
        if (candidatePath.empty()) {
            evidenceComplete = false;
            continue;
        }
        std::wstring candidateFamily;
        std::wstring candidateRelativePath;
        if (!GetPackagePathIdentity(candidatePath, &candidateFamily,
                                    &candidateRelativePath) ||
            candidateFamily != targetFamily ||
            candidateRelativePath != targetRelativePath) {
            continue;
        }
        const ParsedPackageVersion version = ParsePackageVersionFromKey(
            candidatePath);
        if (!version.valid ||
            ComparePackageVersions(version, targetVersion) >= 0) {
            continue;
        }
        const int comparison = bestVersion.valid
            ? ComparePackageVersions(version, bestVersion) : 1;
        if (comparison > 0) {
            bestVersion = version;
            bestIdentity = identity;
            bestKey = key;
            bestPromotedPresent = QueryPromotedValue(identity, &bestPromoted);
            bestCount = 1;
        } else if (comparison == 0) {
            bestCount++;
        }
    }
    RegCloseKey(root);
    if (!enumerationComplete || !evidenceComplete) {
        Wh_Log(L"TRAYKEEPER_UPDATE_PRIOR_REGISTRY_REJECT identity=%llu targetKey=\"%s\" reason=%s candidates=%u",
               static_cast<unsigned long long>(targetWindowsIdentity),
               targetKey.c_str(), enumerationComplete
                   ? L"registry-identity-evidence-incomplete"
                   : L"registry-enumeration-incomplete",
               bestCount);
        return PriorPackagedVersionLookupResult::Rejected;
    }
    if (bestCount == 0) {
        Wh_Log(L"TRAYKEEPER_UPDATE_PRIOR_REGISTRY outcome=no-prior-version identity=%llu targetKey=\"%s\"",
               static_cast<unsigned long long>(targetWindowsIdentity),
               targetKey.c_str());
        return PriorPackagedVersionLookupResult::NoPriorVersion;
    }
    if (bestCount != 1 || bestKey.empty() || !bestPromotedPresent) {
        Wh_Log(L"TRAYKEEPER_UPDATE_PRIOR_REGISTRY_REJECT identity=%llu targetKey=\"%s\" reason=%s candidates=%u promotedValuePresent=%d",
               static_cast<unsigned long long>(targetWindowsIdentity),
               targetKey.c_str(), bestCount > 1 ? L"latest-prior-version-tied"
                                                : L"latest-prior-or-visibility-missing",
               bestCount, bestPromotedPresent ? 1 : 0);
        return PriorPackagedVersionLookupResult::Rejected;
    }
    if (priorWindowsIdentity) *priorWindowsIdentity = bestIdentity;
    if (priorKey) *priorKey = bestKey;
    if (priorPromoted) *priorPromoted = bestPromoted;
    return PriorPackagedVersionLookupResult::UniquePriorVersion;
}

bool CountLivePackageFamilyIdentities(
    std::uint64_t targetWindowsIdentity,
    const std::wstring& packageFamily,
    unsigned int* matchingIdentities,
    bool* targetIdentityFound
) {
    if (matchingIdentities) *matchingIdentities = 0;
    if (targetIdentityFound) *targetIdentityFound = false;
    if (packageFamily.empty()) return false;

    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kNotifyIconSettingsPath, 0,
            KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &root) != ERROR_SUCCESS) {
        return false;
    }

    unsigned int matches = 0;
    bool targetFound = false;
    bool complete = true;
    for (DWORD index = 0;; index++) {
        wchar_t name[256]{};
        DWORD length = ARRAYSIZE(name);
        const LONG enumResult = RegEnumKeyExW(
            root, index, name, &length, nullptr, nullptr, nullptr, nullptr);
        if (enumResult == ERROR_NO_MORE_ITEMS) break;
        if (enumResult != ERROR_SUCCESS) {
            complete = false;
            break;
        }
        wchar_t* end = nullptr;
        const unsigned long long parsed = std::wcstoull(name, &end, 10);
        if (!end || *end != L'\0' || parsed == 0) continue;
        const std::uint64_t identity = static_cast<std::uint64_t>(parsed);
        const std::wstring executablePath = QueryStringValue(
            MakeTrayEntrySubkey(identity), L"ExecutablePath");
        if (executablePath.empty()) {
            // Without the path this registry identity cannot be ruled out as
            // another claimant of the package-family slot.
            complete = false;
            continue;
        }
        if (BuildPackageFamilyKey(executablePath) != packageFamily) continue;
        matches++;
        if (identity == targetWindowsIdentity) targetFound = true;
    }
    RegCloseKey(root);
    if (matchingIdentities) *matchingIdentities = matches;
    if (targetIdentityFound) *targetIdentityFound = targetFound;
    return complete;
}

void ReleasePendingNewIconPlacement(
    PendingNewIconPlacement& pending
) {
    // Pending records contain stable identity data only. COM references are
    // acquired from the live overflow collection for each retry and released
    // immediately after that attempt.
    (void)pending;
}

bool RemovePendingNewIconPlacement(
    const std::wstring& key,
    std::uint64_t generation,
    PendingNewIconPlacement* removed
) {
    std::lock_guard<std::mutex> lock(g_pendingNewIconPlacementMutex);
    auto it = g_pendingNewIconPlacements.find(key);
    if (it == g_pendingNewIconPlacements.end() ||
        it->second.generation != generation) {
        return false;
    }
    if (removed) {
        *removed = std::move(it->second);
    }
    g_pendingNewIconPlacements.erase(it);
    g_pendingNewIconPlacementCount.fetch_sub(1, std::memory_order_relaxed);
    return true;
}

VOID CALLBACK PendingNewIconPlacementExpiryCallback(
    PVOID context,
    BOOLEAN
) {
    const std::uint64_t generation = static_cast<std::uint64_t>(
        reinterpret_cast<std::uintptr_t>(context));
    PendingNewIconPlacement removed;
    bool expired = false;
    {
        std::lock_guard<std::mutex> lock(g_pendingNewIconPlacementMutex);
        for (auto it = g_pendingNewIconPlacements.begin();
             it != g_pendingNewIconPlacements.end(); ++it) {
            if (it->second.generation == generation) {
                removed = std::move(it->second);
                g_pendingNewIconPlacements.erase(it);
                g_pendingNewIconPlacementCount.fetch_sub(
                    1, std::memory_order_relaxed);
                expired = true;
                break;
            }
        }
    }
    if (expired) {
        if (removed.canonicalRestore) {
            Wh_Log(L"TRAYKEEPER_RESTORE_DEFERRED_EXPIRED "
                   L"identity=%llu key=\"%s\" retries=%u "
                   L"reason=\"evidence-did-not-become-sufficient\"",
                   static_cast<unsigned long long>(removed.windowsIdentity),
                   removed.key.c_str(), removed.attempts);
        } else {
            Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_EXPIRED "
                   L"identity=%llu key=\"%s\" attempts=%u reason=\"lifetime-expired\"",
                   static_cast<unsigned long long>(removed.windowsIdentity),
                   removed.key.c_str(), removed.attempts);
        }
        ReleasePendingNewIconPlacement(removed);
    }
}

bool IsPendingNewIconPlacement(
    const std::wstring& key,
    std::uint64_t generation
) {
    std::lock_guard<std::mutex> lock(g_pendingNewIconPlacementMutex);
    auto it = g_pendingNewIconPlacements.find(key);
    return it != g_pendingNewIconPlacements.end() &&
           it->second.generation == generation;
}

HWND FindCurrentProcessTaskbarWindow();
void ArmPendingNewIconRetry();

bool SchedulePendingNewIconPlacement(
    void* manager,
    const LiveIdentityMapping& mapping,
    const std::wstring& key,
    const wchar_t* reason,
    bool canonicalRestore = false,
    const LiveOverflowSnapshot* restoreSnapshot = nullptr,
    bool precedingFound = false,
    bool followingFound = false
) {
    std::lock_guard<std::mutex> lifecycleLock(
        g_pendingNewIconPlacementLifecycleMutex);
    if (g_pendingNewIconPlacementShuttingDown.load(
            std::memory_order_acquire)) {
        return false;
    }

    if (key.empty() || !mapping.resolvedIcon.get() || !manager) {
        Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_SCHEDULE_FAILED "
               L"identity=%llu key=\"%s\" reason=\"missing-live-context\"",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str());
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_pendingNewIconPlacementMutex);
        const auto existing = g_pendingNewIconPlacements.find(key);
        if (existing != g_pendingNewIconPlacements.end()) {
            return existing->second.canonicalRestore == canonicalRestore;
        }
    }

    if (!g_pendingNewIconPlacementTimerQueue) {
        Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_SCHEDULE_FAILED "
               L"identity=%llu key=\"%s\" reason=\"expiry-timer-unavailable\"",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str());
        return false;
    }

    const std::uint64_t generation =
        g_pendingNewIconPlacementGeneration.fetch_add(
            1, std::memory_order_relaxed) + 1;
    HANDLE expiryTimer = nullptr;
    if (!CreateTimerQueueTimer(
            &expiryTimer,
            g_pendingNewIconPlacementTimerQueue,
            PendingNewIconPlacementExpiryCallback,
            reinterpret_cast<PVOID>(static_cast<std::uintptr_t>(generation)),
            kPendingNewIconPlacementLifetimeMs,
            0,
            WT_EXECUTEONLYONCE)) {
        Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_SCHEDULE_FAILED "
               L"identity=%llu key=\"%s\" reason=\"expiry-timer-create-failed\" error=%lu",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str(), GetLastError());
        return false;
    }

    PendingNewIconPlacement pending;
    pending.key = key;
    pending.windowsIdentity = mapping.windowsIdentity;
    pending.taskbarThreadId = GetCurrentThreadId();
    pending.createdTick = GetTickCount64();
    pending.lastAttemptTick = pending.createdTick;
    pending.generation = generation;
    pending.canonicalRestore = canonicalRestore;

    bool inserted = false;
    {
        std::lock_guard<std::mutex> lock(g_pendingNewIconPlacementMutex);
        inserted = g_pendingNewIconPlacements.emplace(key, pending).second;
        if (inserted) {
            g_pendingNewIconPlacementCount.fetch_add(
                1, std::memory_order_relaxed);
        }
    }
    if (!inserted) {
        ReleasePendingNewIconPlacement(pending);
        return true;
    }

    if (canonicalRestore) {
        Wh_Log(L"TRAYKEEPER_RESTORE_DEFERRED_SCHEDULED "
               L"identity=%llu key=\"%s\" reason=\"%s\" "
               L"entries=%u mappedEntries=%u precedingFound=%d "
               L"followingFound=%d threadId=%lu retryIntervalMs=%llu "
               L"maxRetries=%u lifetimeMs=%lu",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str(), reason ? reason : L"insufficient-evidence",
               restoreSnapshot ? restoreSnapshot->size : 0,
               restoreSnapshot ? restoreSnapshot->mappedEntries : 0,
               precedingFound ? 1 : 0, followingFound ? 1 : 0,
               pending.taskbarThreadId,
               static_cast<unsigned long long>(
                   kPendingNewIconPlacementRetryIntervalMs),
               kPendingNewIconPlacementMaxAttempts,
               kPendingNewIconPlacementLifetimeMs);
    } else {
        Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_SCHEDULED "
               L"identity=%llu key=\"%s\" reason=\"%s\" "
               L"threadId=%lu maxAttempts=%u lifetimeMs=%lu",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str(), reason ? reason : L"state-not-ready",
               pending.taskbarThreadId,
               kPendingNewIconPlacementMaxAttempts,
               kPendingNewIconPlacementLifetimeMs);
    }
    ArmPendingNewIconRetry();
    return true;
}

void CancelPendingNewIconPlacementForExternalMove(
    std::uint64_t windowsIdentity,
    const std::wstring& key
) {
    PendingNewIconPlacement removed;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_pendingNewIconPlacementMutex);
        auto it = key.empty()
            ? g_pendingNewIconPlacements.end()
            : g_pendingNewIconPlacements.find(key);
        if (it != g_pendingNewIconPlacements.end() &&
            it->second.windowsIdentity == windowsIdentity) {
            removed = std::move(it->second);
            g_pendingNewIconPlacements.erase(it);
            g_pendingNewIconPlacementCount.fetch_sub(
                1, std::memory_order_relaxed);
            found = true;
        }
    }
    if (found) {
        if (removed.canonicalRestore) {
            Wh_Log(L"TRAYKEEPER_RESTORE_DEFERRED_CANCELLED "
                   L"identity=%llu key=\"%s\" reason=\"user-or-external-move\"",
                   static_cast<unsigned long long>(windowsIdentity),
                   removed.key.c_str());
        } else {
            Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_CANCELLED "
                   L"identity=%llu key=\"%s\" reason=\"user-or-external-move\"",
                   static_cast<unsigned long long>(windowsIdentity),
                   removed.key.c_str());
        }
        ReleasePendingNewIconPlacement(removed);
    }
}

enum class NewIconPlacementAttemptResult {
    Succeeded,
    Retry
};

NewIconPlacementAttemptResult RestoreCanonicalRelation(
    void* manager,
    std::uintptr_t implementationAddress,
    bool deferredAttempt,
    std::uint64_t pendingGeneration
);

bool MoveTaskbarIconThroughCurrentContext(
    void* manager, void* iconAbi, int location, unsigned int index
) {
    if (manager && NotificationAreaIconManager_MoveIcon && iconAbi) {
        void* iconArgument = iconAbi;
        NotificationAreaIconManager_MoveIcon(
            manager, &iconArgument, location, index);
        return true;
    }
    if (g_pendingRetryTaskbarModel5 &&
        TaskbarModel_MoveNotificationAreaIcon_Original && iconAbi) {
        const HRESULT result = static_cast<HRESULT>(
            TaskbarModel_MoveNotificationAreaIcon_Original(
                g_pendingRetryTaskbarModel5, iconAbi, location, index));
        return SUCCEEDED(result);
    }
    return false;
}

NewIconPlacementAttemptResult AttemptNewIconPlaceAtEnd(
    void* manager,
    const LiveIdentityMapping& mapping,
    const std::wstring& key,
    std::uint64_t pendingGeneration,
    unsigned int attemptNumber,
    bool deferred
) {
    Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_ATTEMPT_BEGIN "
           L"identity=%llu key=\"%s\" deferred=%d attempt=%u "
           L"manager=%p abi=%p threadId=%lu",
           static_cast<unsigned long long>(mapping.windowsIdentity),
           key.c_str(), deferred ? 1 : 0, attemptNumber, manager,
           mapping.resolvedIcon.get(), GetCurrentThreadId());
    const LiveOverflowSnapshot overflow =
        CaptureLiveOverflowSnapshot(mapping.resolvedIcon.get());
    Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_ATTEMPT_OVERFLOW_CAPTURED "
           L"identity=%llu valid=%d found=%d index=%u count=%u failure=%s",
           static_cast<unsigned long long>(mapping.windowsIdentity),
           overflow.valid ? 1 : 0, overflow.targetFound ? 1 : 0,
           overflow.targetIndex, overflow.size,
           overflow.failureStage ? overflow.failureStage : L"none");
    Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_ATTEMPT_VISIBLE_CAPTURE_BEGIN "
           L"identity=%llu abi=%p",
           static_cast<unsigned long long>(mapping.windowsIdentity),
           mapping.resolvedIcon.get());
    const LiveVisibleMembership visible =
        CaptureLiveVisibleMembership(mapping.resolvedIcon.get());
    Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_ATTEMPT_VISIBLE_CAPTURE_END "
           L"identity=%llu valid=%d found=%d index=%u count=%u failure=%s",
           static_cast<unsigned long long>(mapping.windowsIdentity),
           visible.valid ? 1 : 0, visible.targetFound ? 1 : 0,
           visible.targetIndex, visible.size,
           visible.failureStage ? visible.failureStage : L"none");

    const bool inOverflow = overflow.valid && overflow.targetFound;
    const bool inVisible = visible.valid && visible.targetFound;
    const unsigned int logicalOccurrences = inOverflow
        ? CountOverflowLogicalKey(overflow, key)
        : 0;

    const wchar_t* currentState = L"neither-or-not-queryable";
    if (inOverflow && inVisible) {
        currentState = L"both-collections-ambiguous";
    } else if (inOverflow) {
        currentState = L"overflow";
    } else if (inVisible) {
        currentState = L"visible";
    }

    Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_STATE "
           L"identity=%llu key=\"%s\" state=%s "
           L"overflowValid=%d overflowFailure=%s overflowFound=%d "
           L"overflowIndex=%u overflowCount=%u visibleValid=%d "
           L"visibleFailure=%s visibleFound=%d visibleIndex=%u visibleCount=%u "
           L"overflowGetterResult=0x%08X vectorQueryResult=0x%08X "
           L"overflowSizeResult=0x%08X",
           static_cast<unsigned long long>(mapping.windowsIdentity),
           key.c_str(), currentState, overflow.valid ? 1 : 0,
           overflow.failureStage ? overflow.failureStage : L"none",
           overflow.targetFound ? 1 : 0, overflow.targetIndex, overflow.size,
           visible.valid ? 1 : 0,
           visible.failureStage ? visible.failureStage : L"none",
           visible.targetFound ? 1 : 0, visible.targetIndex, visible.size,
           static_cast<unsigned int>(overflow.getterResult),
           static_cast<unsigned int>(overflow.vectorQueryResult),
           static_cast<unsigned int>(overflow.sizeResult));

    if (!overflow.valid || (!inOverflow && (!visible.valid || !inVisible)) ||
        (inOverflow && inVisible) || (inOverflow && logicalOccurrences != 1)) {
        const wchar_t* reason = !overflow.valid
            ? (overflow.failureStage ? overflow.failureStage
                                     : L"overflow-snapshot-unavailable")
            : (inOverflow && inVisible
                   ? L"icon-found-in-both-collections"
                   : (inOverflow && logicalOccurrences != 1
                          ? L"logical-key-not-unique-in-overflow"
                          : (!visible.valid
                                 ? (visible.failureStage
                                        ? visible.failureStage
                                        : L"visible-snapshot-unavailable")
                                 : L"icon-found-in-neither-collection")));
        Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_ATTEMPT "
               L"identity=%llu key=\"%s\" attempt=%u deferred=%d "
               L"result=retry reason=\"%s\"",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str(), attemptNumber, deferred ? 1 : 0, reason);
        return NewIconPlacementAttemptResult::Retry;
    }

    if (deferred && !IsPendingNewIconPlacement(key, pendingGeneration)) {
        return NewIconPlacementAttemptResult::Retry;
    }

    const unsigned int desiredIndex = inOverflow
        ? overflow.size - 1
        : overflow.size;
    const bool alreadyAtEnd = inOverflow &&
                              overflow.targetIndex == desiredIndex;
    bool moveVerified = alreadyAtEnd;

    if (!alreadyAtEnd && mapping.resolvedIcon.get() &&
        ((manager && NotificationAreaIconManager_MoveIcon) ||
         g_pendingRetryTaskbarModel5)) {
        MarkInternalMoveWindow(mapping.windowsIdentity);
        DWORD promotedBefore = 0;
        const bool hasPromotedBefore = QueryPromotedValue(
            mapping.windowsIdentity, &promotedBefore);
        Wh_Log(L"TRAYKEEPER_DIAG_INTERNAL_MOVE_BEGIN "
               L"kind=new-icon-place-at-end source=%s "
               L"identity=%llu key=\"%s\" location=%d requestedIndex=%u "
               L"IsPromoted=%s%lu",
               inVisible ? L"visible" : L"overflow",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str(), kOverflowLocation, desiredIndex,
               hasPromotedBefore ? L"" : L"<missing>/",
               hasPromotedBefore ? promotedBefore : 0);

        g_internalMoveDepth++;
        moveVerified = MoveTaskbarIconThroughCurrentContext(
            manager, mapping.resolvedIcon.get(), kOverflowLocation, desiredIndex);
        g_internalMoveDepth--;

        const LiveOverflowSnapshot after =
            CaptureLiveOverflowSnapshot(mapping.resolvedIcon.get());
        const LiveVisibleMembership visibleAfter =
            CaptureLiveVisibleMembership(mapping.resolvedIcon.get());
        DWORD promotedAfter = 0;
        const bool hasPromotedAfter = QueryPromotedValue(
            mapping.windowsIdentity, &promotedAfter);
        moveVerified = after.valid && after.targetFound &&
                       after.size > 0 &&
                       after.targetIndex == after.size - 1 &&
                       CountOverflowLogicalKey(after, key) == 1 &&
                       visibleAfter.valid && !visibleAfter.targetFound;
        Wh_Log(L"TRAYKEEPER_DIAG_INTERNAL_MOVE_END "
               L"kind=new-icon-place-at-end identity=%llu key=\"%s\" "
               L"targetFound=%d targetIndex=%u count=%u visibleValid=%d "
               L"visibleFound=%d verified=%d "
               L"IsPromoted=%s%lu",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str(), after.targetFound ? 1 : 0, after.targetIndex,
               after.size, visibleAfter.valid ? 1 : 0,
               visibleAfter.targetFound ? 1 : 0, moveVerified ? 1 : 0,
               hasPromotedAfter ? L"" : L"<missing>/",
               hasPromotedAfter ? promotedAfter : 0);
    }

    if (!moveVerified) {
        Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_ATTEMPT "
               L"identity=%llu key=\"%s\" attempt=%u deferred=%d "
               L"result=retry reason=\"placement-not-verified\"",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str(), attemptNumber, deferred ? 1 : 0);
        return NewIconPlacementAttemptResult::Retry;
    }

    bool persisted = false;
    const bool adopted = AppendNewCanonicalKeyAtEnd(key, &persisted);
    Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_RESULT "
           L"identity=%llu key=\"%s\" attempt=%u deferred=%d "
           L"outcome=%s source=%s finalIndex=%u persisted=%d adopted=%d",
           static_cast<unsigned long long>(mapping.windowsIdentity),
           key.c_str(), attemptNumber, deferred ? 1 : 0,
           adopted && persisted ? L"succeeded" : L"retry",
           inVisible ? L"visible-to-overflow" : L"overflow",
           desiredIndex, persisted ? 1 : 0, adopted ? 1 : 0);
    return adopted && persisted
        ? NewIconPlacementAttemptResult::Succeeded
        : NewIconPlacementAttemptResult::Retry;
}

bool RestoreUpdatedIconVisibility(
    void* manager,
    const LiveIdentityMapping& mapping,
    const std::wstring& key,
    const std::vector<std::wstring>& canonical,
    std::size_t canonicalIndex,
    DWORD wasPromoted
) {
    if ((!manager || !NotificationAreaIconManager_MoveIcon) &&
        !g_pendingRetryTaskbarModel5) return false;
    if (!mapping.resolvedIcon.get() ||
        canonicalIndex >= canonical.size() || canonical[canonicalIndex] != key) {
        return false;
    }
    LiveOverflowSnapshot overflow = CaptureLiveOverflowSnapshot(mapping.resolvedIcon.get());
    LiveVisibleMembership visible = CaptureLiveVisibleMembership(mapping.resolvedIcon.get());
    if (!overflow.valid || !visible.valid ||
        visible.logicalKeys.size() != visible.size ||
        (overflow.targetFound && visible.targetFound)) {
        Wh_Log(L"TRAYKEEPER_UPDATE_VISIBILITY_REJECT identity=%llu reason=collection-snapshot-ambiguous",
               static_cast<unsigned long long>(mapping.windowsIdentity));
        return false;
    }

    int destination = 0;
    unsigned int desiredIndex = 0;
    if (wasPromoted != 0) {
        // Keep a previously visible icon visible and insert it before the
        // first uniquely ordered visible successor in the canonical sequence.
        unsigned int precedingVisible = 0;
        bool successorFound = false;
        for (const std::wstring& otherKey : visible.logicalKeys) {
            if (otherKey == key) continue;
            if (otherKey.empty()) {
                Wh_Log(L"TRAYKEEPER_UPDATE_VISIBILITY_REJECT identity=%llu reason=visible-neighbor-unmapped",
                       static_cast<unsigned long long>(mapping.windowsIdentity));
                return false;
            }
            const auto first = std::find(canonical.begin(), canonical.end(), otherKey);
            if (first == canonical.end() ||
                std::find(std::next(first), canonical.end(), otherKey) != canonical.end()) {
                Wh_Log(L"TRAYKEEPER_UPDATE_VISIBILITY_REJECT identity=%llu reason=visible-neighbor-not-unique key=\"%s\"",
                       static_cast<unsigned long long>(mapping.windowsIdentity),
                       otherKey.c_str());
                return false;
            }
            if (static_cast<std::size_t>(std::distance(canonical.begin(), first)) >
                canonicalIndex) {
                desiredIndex = precedingVisible;
                successorFound = true;
                break;
            }
            precedingVisible++;
        }
        if (!successorFound) desiredIndex = precedingVisible;
        if (visible.targetFound && visible.targetIndex == desiredIndex &&
            !overflow.targetFound) {
            return true;
        }
    } else {
        destination = kOverflowLocation;
        desiredIndex = overflow.size;
        if (overflow.targetFound && !visible.targetFound) return true;
    }

    Wh_Log(L"TRAYKEEPER_UPDATE_VISIBILITY_MOVE_BEGIN identity=%llu key=\"%s\" priorIsPromoted=%lu destination=%s index=%u",
           static_cast<unsigned long long>(mapping.windowsIdentity), key.c_str(),
           wasPromoted, destination == kOverflowLocation ? L"overflow" : L"visible",
           desiredIndex);
    MarkInternalMoveWindow(mapping.windowsIdentity);
    g_internalMoveDepth++;
    const bool moveIssued = MoveTaskbarIconThroughCurrentContext(
        manager, mapping.resolvedIcon.get(), destination, desiredIndex);
    g_internalMoveDepth--;
    if (!moveIssued) return false;
    overflow = CaptureLiveOverflowSnapshot(mapping.resolvedIcon.get());
    visible = CaptureLiveVisibleMembership(mapping.resolvedIcon.get());
    const bool verified = overflow.valid && visible.valid &&
        (wasPromoted != 0
            ? visible.targetFound && !overflow.targetFound
            : overflow.targetFound && !visible.targetFound);
    Wh_Log(L"TRAYKEEPER_UPDATE_VISIBILITY_MOVE_END identity=%llu verified=%d visibleFound=%d visibleIndex=%u overflowFound=%d overflowIndex=%u",
           static_cast<unsigned long long>(mapping.windowsIdentity),
           verified ? 1 : 0, visible.targetFound ? 1 : 0,
           visible.targetIndex, overflow.targetFound ? 1 : 0,
           overflow.targetIndex);
    return verified;
}

void* AcquireCurrentOverflowIconAtIndex(
    unsigned int index,
    const LiveOverflowEntry& expected
) {
    void* model = g_taskbarModel6.load(std::memory_order_acquire);
    if (!model || !TaskbarModel_GetOverflowIcons_Original ||
        !g_notificationAreaIconVectorId) {
        return nullptr;
    }

    void* collectionAbi = nullptr;
    const HRESULT getterResult = static_cast<HRESULT>(
        TaskbarModel_GetOverflowIcons_Original(model, &collectionAbi));
    if (FAILED(getterResult) || !collectionAbi) {
        return nullptr;
    }

    void* vectorAbi = nullptr;
    const HRESULT queryResult = reinterpret_cast<IUnknown*>(collectionAbi)
        ->QueryInterface(*g_notificationAreaIconVectorId, &vectorAbi);
    if (FAILED(queryResult) || !vectorAbi) {
        reinterpret_cast<IUnknown*>(collectionAbi)->Release();
        return nullptr;
    }

    void* acquired = nullptr;
    void** vtable = *reinterpret_cast<void***>(vectorAbi);
    if (vtable && vtable[6] && vtable[7]) {
        const auto getAt = reinterpret_cast<Vector_GetAt_t>(vtable[6]);
        const auto getSize = reinterpret_cast<Vector_GetSize_t>(vtable[7]);
        unsigned int liveSize = 0;
        if (SUCCEEDED(getSize(vectorAbi, &liveSize)) && index < liveSize) {
            void* iconAbi = nullptr;
            if (SUCCEEDED(getAt(vectorAbi, index, &iconAbi)) && iconAbi) {
                LiveIdentityMapping mapping;
                if (LookupLiveMapping(iconAbi, &mapping) &&
                    mapping.windowsIdentity == expected.windowsIdentity &&
                    BuildLogicalKey(mapping.windowsIdentity) == expected.logicalKey) {
                    acquired = iconAbi;
                } else {
                    reinterpret_cast<IUnknown*>(iconAbi)->Release();
                }
            }
        }
    }
    reinterpret_cast<IUnknown*>(vectorAbi)->Release();
    reinterpret_cast<IUnknown*>(collectionAbi)->Release();
    return acquired;
}

void* AcquireCurrentVisibleIconAtIndex(
    unsigned int index,
    std::uint64_t expectedIdentity,
    const std::wstring& expectedKey
) {
    void* model6 = g_taskbarModel6.load(std::memory_order_acquire);
    if (!model6 || !g_taskbarModel3InterfaceId ||
        !TaskbarModel_GetVisibleIcons_Original ||
        !g_notificationAreaIconVectorId) {
        return nullptr;
    }
    void* model3 = nullptr;
    if (FAILED(reinterpret_cast<IUnknown*>(model6)->QueryInterface(
            *g_taskbarModel3InterfaceId, &model3)) || !model3) {
        return nullptr;
    }
    void* collectionAbi = nullptr;
    const HRESULT getterResult = static_cast<HRESULT>(
        TaskbarModel_GetVisibleIcons_Original(model3, &collectionAbi));
    reinterpret_cast<IUnknown*>(model3)->Release();
    if (FAILED(getterResult) || !collectionAbi) {
        return nullptr;
    }
    void* vectorAbi = nullptr;
    const HRESULT queryResult = reinterpret_cast<IUnknown*>(collectionAbi)
        ->QueryInterface(*g_notificationAreaIconVectorId, &vectorAbi);
    if (FAILED(queryResult) || !vectorAbi) {
        reinterpret_cast<IUnknown*>(collectionAbi)->Release();
        return nullptr;
    }
    void* acquired = nullptr;
    void** vtable = *reinterpret_cast<void***>(vectorAbi);
    if (vtable && vtable[6] && vtable[7]) {
        const auto getAt = reinterpret_cast<Vector_GetAt_t>(vtable[6]);
        const auto getSize = reinterpret_cast<Vector_GetSize_t>(vtable[7]);
        unsigned int liveSize = 0;
        if (SUCCEEDED(getSize(vectorAbi, &liveSize)) && index < liveSize) {
            void* iconAbi = nullptr;
            if (SUCCEEDED(getAt(vectorAbi, index, &iconAbi)) && iconAbi) {
                LiveIdentityMapping mapping;
                if (LookupLiveMapping(iconAbi, &mapping) &&
                    mapping.windowsIdentity == expectedIdentity &&
                    BuildLogicalKey(mapping.windowsIdentity) == expectedKey) {
                    acquired = iconAbi;
                } else {
                    reinterpret_cast<IUnknown*>(iconAbi)->Release();
                }
            }
        }
    }
    reinterpret_cast<IUnknown*>(vectorAbi)->Release();
    reinterpret_cast<IUnknown*>(collectionAbi)->Release();
    return acquired;
}

void ProcessPendingNewIconPlacements(void* currentManager) {
    if (g_pendingNewIconPlacementShuttingDown.load(
            std::memory_order_acquire) ||
        g_pendingNewIconPlacementCount.load(std::memory_order_relaxed) == 0 ||
        g_processingPendingNewIconPlacements) {
        return;
    }

    void* freshTaskbarModel5 = nullptr;
    g_pendingRetryTaskbarModel5 = nullptr;
    if (!currentManager) {
        void* model6 = g_taskbarModel6.load(std::memory_order_acquire);
        if (!model6 || !g_taskbarModel5InterfaceId ||
            g_taskbarModelThreadId.load(std::memory_order_acquire) !=
                GetCurrentThreadId()) {
            return;
        }
        const HRESULT queryResult = reinterpret_cast<IUnknown*>(model6)
            ->QueryInterface(*g_taskbarModel5InterfaceId,
                             &freshTaskbarModel5);
        if (FAILED(queryResult) || !freshTaskbarModel5) {
            if (freshTaskbarModel5) {
                reinterpret_cast<IUnknown*>(freshTaskbarModel5)->Release();
            }
            Wh_Log(L"TRAYKEEPER_RESTORE_RETRY_SKIPPED reason=taskbar-model5-query-failed result=0x%08X",
                   static_cast<unsigned int>(queryResult));
            return;
        }
        g_pendingRetryTaskbarModel5 = freshTaskbarModel5;
    }
    g_processingPendingNewIconPlacements = true;

    std::vector<PendingNewIconPlacement> pending;
    const DWORD currentThreadId = GetCurrentThreadId();
    const ULONGLONG now = GetTickCount64();
    {
        std::lock_guard<std::mutex> lock(g_pendingNewIconPlacementMutex);
        pending.reserve(g_pendingNewIconPlacements.size());
        for (auto& item : g_pendingNewIconPlacements) {
            PendingNewIconPlacement& stored = item.second;
            if (stored.taskbarThreadId != currentThreadId) {
                if (!stored.threadMismatchLogged) {
                    Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_THREAD_MISMATCH "
                           L"identity=%llu key=\"%s\" scheduledThreadId=%lu "
                           L"currentThreadId=%lu",
                           static_cast<unsigned long long>(
                               stored.windowsIdentity),
                           stored.key.c_str(), stored.taskbarThreadId,
                           currentThreadId);
                    stored.threadMismatchLogged = true;
                }
                continue;
            }
            if (now - stored.lastAttemptTick <
                kPendingNewIconPlacementRetryIntervalMs) {
                if (!stored.retryIntervalSkipLogged) {
                    Wh_Log(L"TRAYKEEPER_RESTORE_ITEM_SKIPPED identity=%llu key=\"%s\" reason=retry-interval scheduledThreadId=%lu currentThreadId=%lu elapsedMs=%llu requiredMs=%llu attempts=%u",
                           static_cast<unsigned long long>(stored.windowsIdentity),
                           stored.key.c_str(), stored.taskbarThreadId,
                           currentThreadId,
                           static_cast<unsigned long long>(now - stored.lastAttemptTick),
                           static_cast<unsigned long long>(kPendingNewIconPlacementRetryIntervalMs),
                           stored.attempts);
                    stored.retryIntervalSkipLogged = true;
                }
                continue;
            }
            stored.retryIntervalSkipLogged = false;
            stored.lastAttemptTick = now;
            stored.attempts++;
            PendingNewIconPlacement copy = stored;
            pending.push_back(std::move(copy));
        }
    }

    for (PendingNewIconPlacement& item : pending) {
        const unsigned int attemptNumber = item.attempts;
        if (!IsPendingNewIconPlacement(item.key, item.generation)) {
            Wh_Log(L"TRAYKEEPER_RESTORE_ITEM_SKIPPED identity=%llu key=\"%s\" reason=removed-before-processing generation=%llu attempt=%u",
                   static_cast<unsigned long long>(item.windowsIdentity),
                   item.key.c_str(),
                   static_cast<unsigned long long>(item.generation),
                   attemptNumber);
            ReleasePendingNewIconPlacement(item);
            continue;
        }

        if (!item.canonicalRestore &&
            static_cast<NewIconBehavior>(g_traykeeperNewIconBehavior.load(
                std::memory_order_acquire)) != NewIconBehavior::PlaceAtEnd) {
            PendingNewIconPlacement removed;
            if (RemovePendingNewIconPlacement(
                    item.key, item.generation, &removed)) {
                Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_CANCELLED "
                       L"identity=%llu key=\"%s\" "
                       L"reason=\"placement-setting-changed\"",
                       static_cast<unsigned long long>(removed.windowsIdentity),
                       removed.key.c_str());
                ReleasePendingNewIconPlacement(removed);
            }
            ReleasePendingNewIconPlacement(item);
            continue;
        }

        if (attemptNumber > kPendingNewIconPlacementMaxAttempts) {
            PendingNewIconPlacement removed;
            if (RemovePendingNewIconPlacement(
                    item.key, item.generation, &removed)) {
                Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_EXHAUSTED "
                       L"identity=%llu key=\"%s\" attempts=%u "
                       L"reason=\"retry-limit-reached\"",
                       static_cast<unsigned long long>(removed.windowsIdentity),
                       removed.key.c_str(), removed.attempts);
                ReleasePendingNewIconPlacement(removed);
            }
            ReleasePendingNewIconPlacement(item);
            continue;
        }

        if (item.canonicalRestore) {
            Wh_Log(L"TRAYKEEPER_RESTORE_DEFERRED_RETRY "
                   L"identity=%llu key=\"%s\" attempt=%u threadId=%lu",
                   static_cast<unsigned long long>(item.windowsIdentity),
                   item.key.c_str(), attemptNumber, GetCurrentThreadId());
        } else {
            Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_ATTEMPT_BEGIN "
                   L"identity=%llu key=\"%s\" attempt=%u threadId=%lu",
                   static_cast<unsigned long long>(item.windowsIdentity),
                   item.key.c_str(), attemptNumber, GetCurrentThreadId());
        }
        const LiveOverflowSnapshot current = CaptureLiveOverflowSnapshot(nullptr);
        const LiveOverflowEntry* liveEntry = nullptr;
        unsigned int liveIndex = 0;
        if (current.valid && current.entries.size() == current.size) {
            for (unsigned int index = 0; index < current.entries.size(); ++index) {
                const auto& candidate = current.entries[index];
                if (candidate.mapped && candidate.uniqueLogical &&
                    candidate.windowsIdentity == item.windowsIdentity &&
                    candidate.logicalKey == item.key) {
                    if (liveEntry) {
                        liveEntry = nullptr;
                        break;
                    }
                    liveEntry = &candidate;
                    liveIndex = index;
                }
            }
        }
        void* freshAbi = liveEntry
            ? AcquireCurrentOverflowIconAtIndex(liveIndex, *liveEntry)
            : nullptr;
        if (!freshAbi) {
            // A deferred visibility restoration may target an icon that is
            // currently visible. Reacquire it from that live collection too.
            const LiveVisibleMembership visible =
                CaptureLiveVisibleMembership(nullptr);
            unsigned int visibleIndex = 0;
            unsigned int visibleMatches = 0;
            if (visible.valid) {
                for (unsigned int index = 0; index < visible.logicalKeys.size(); ++index) {
                    if (visible.logicalKeys[index] == item.key) {
                        visibleIndex = index;
                        ++visibleMatches;
                    }
                }
            }
            if (visibleMatches == 1) {
                freshAbi = AcquireCurrentVisibleIconAtIndex(
                    visibleIndex, item.windowsIdentity, item.key);
            }
        }
        LiveIdentityMapping mapping;
        const bool freshMapping = freshAbi && LookupLiveMapping(freshAbi, &mapping) &&
            mapping.windowsIdentity == item.windowsIdentity &&
            BuildLogicalKey(mapping.windowsIdentity) == item.key;
        NewIconPlacementAttemptResult result =
            NewIconPlacementAttemptResult::Retry;
        if (freshMapping) {
            if (item.canonicalRestore) {
                result = RestoreCanonicalRelation(
                    currentManager, mapping.implementationAddress, true,
                    item.generation);
            } else {
                result = AttemptNewIconPlaceAtEnd(
                    currentManager, mapping, item.key, item.generation,
                    attemptNumber, true);
            }
        } else {
            Wh_Log(L"TRAYKEEPER_RESTORE_ITEM_SKIPPED identity=%llu key=\"%s\" reason=\"fresh-live-icon-reference-unavailable-or-identity-changed\" attempt=%u",
                   static_cast<unsigned long long>(item.windowsIdentity),
                   item.key.c_str(), attemptNumber);
        }
        if (freshAbi) reinterpret_cast<IUnknown*>(freshAbi)->Release();
        if (result == NewIconPlacementAttemptResult::Succeeded) {
            PendingNewIconPlacement removed;
            if (RemovePendingNewIconPlacement(
                    item.key, item.generation, &removed)) {
                if (removed.canonicalRestore) {
                    Wh_Log(L"TRAYKEEPER_RESTORE_DEFERRED_COMPLETED "
                           L"identity=%llu key=\"%s\" retries=%u "
                           L"reason=\"evidence-sufficient-or-no-move-needed\"",
                           static_cast<unsigned long long>(
                               removed.windowsIdentity),
                           removed.key.c_str(), removed.attempts);
                }
                ReleasePendingNewIconPlacement(removed);
            }
        } else if (attemptNumber >=
                   kPendingNewIconPlacementMaxAttempts) {
            PendingNewIconPlacement removed;
            if (RemovePendingNewIconPlacement(
                    item.key, item.generation, &removed)) {
                if (removed.canonicalRestore) {
                    Wh_Log(L"TRAYKEEPER_RESTORE_DEFERRED_EXHAUSTED "
                           L"identity=%llu key=\"%s\" retries=%u "
                           L"reason=\"max-retries-reached; icon-left-in-current-position\"",
                           static_cast<unsigned long long>(
                               removed.windowsIdentity),
                           removed.key.c_str(), removed.attempts);
                } else {
                    Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_EXHAUSTED "
                           L"identity=%llu key=\"%s\" attempts=%u "
                           L"reason=\"retry-limit-reached\"",
                           static_cast<unsigned long long>(removed.windowsIdentity),
                           removed.key.c_str(), removed.attempts);
                }
                ReleasePendingNewIconPlacement(removed);
            }
        }
        ReleasePendingNewIconPlacement(item);
    }

    g_processingPendingNewIconPlacements = false;
    g_pendingRetryTaskbarModel5 = nullptr;
    if (freshTaskbarModel5) {
        reinterpret_cast<IUnknown*>(freshTaskbarModel5)->Release();
    }
    if (g_pendingNewIconPlacementCount.load(std::memory_order_relaxed) != 0) {
        ArmPendingNewIconRetry();
    }
}

LRESULT CALLBACK PendingNewIconRetrySubclass(
    HWND window, UINT message, WPARAM wParam, LPARAM lParam,
    UINT_PTR subclassId, DWORD_PTR
) {
    if (message == WM_NCDESTROY ||
        message == kPendingNewIconRetryStopMessage) {
        KillTimer(window, kPendingNewIconRetryTimerId);
        RemoveWindowSubclass(window, PendingNewIconRetrySubclass,
                             subclassId);
        g_pendingRetryWindow.store(nullptr, std::memory_order_release);
        if (message == WM_NCDESTROY) {
            return DefSubclassProc(window, message, wParam, lParam);
        }
        return 0;
    }
    if (message != WM_TIMER || wParam != kPendingNewIconRetryTimerId) {
        return DefSubclassProc(window, message, wParam, lParam);
    }
    KillTimer(window, kPendingNewIconRetryTimerId);
    if (g_pendingNewIconRetryStopping.load(std::memory_order_acquire) ||
        g_pendingNewIconPlacementShuttingDown.load(std::memory_order_acquire)) {
        return 0;
    }
    ProcessPendingNewIconPlacements(nullptr);
    return 0;
}

void ArmPendingNewIconRetry() {
    std::lock_guard<std::mutex> retryLock(g_pendingNewIconRetryLifecycleMutex);
    if (g_pendingNewIconRetryStopping.load(std::memory_order_acquire) ||
        g_pendingNewIconPlacementShuttingDown.load(std::memory_order_acquire) ||
        g_pendingNewIconPlacementCount.load(std::memory_order_relaxed) == 0) {
        return;
    }
    HWND window = g_pendingRetryWindow.load(std::memory_order_acquire);
    if (!window) {
        window = FindCurrentProcessTaskbarWindow();
        if (!window || !SetWindowSubclass(
                window, PendingNewIconRetrySubclass,
                kPendingNewIconRetryTimerId, 0)) {
            Wh_Log(L"TRAYKEEPER_RESTORE_RETRY_SCHEDULE_FAILED reason=taskbar-subclass-unavailable");
            return;
        }
        g_pendingRetryWindow.store(window, std::memory_order_release);
    }
    if (!SetTimer(window, kPendingNewIconRetryTimerId,
                  static_cast<UINT>(kPendingNewIconPlacementRetryIntervalMs),
                  nullptr)) {
        Wh_Log(L"TRAYKEEPER_RESTORE_RETRY_SCHEDULE_FAILED reason=timer-unavailable error=%lu",
               GetLastError());
    }
}

void StopPendingNewIconRetry() {
    HWND window = nullptr;
    {
        std::lock_guard<std::mutex> retryLock(g_pendingNewIconRetryLifecycleMutex);
        g_pendingNewIconRetryStopping.store(true, std::memory_order_release);
        window = g_pendingRetryWindow.load(std::memory_order_acquire);
    }
    if (!window) return;
    for (;;) {
        DWORD_PTR result = 0;
        if (SendMessageTimeoutW(window, kPendingNewIconRetryStopMessage, 0, 0,
                                SMTO_ABORTIFHUNG, 3000, &result)) {
            // The subclass removes itself before acknowledging the stop message.
            return;
        }

        DWORD processId = 0;
        const DWORD threadId = IsWindow(window)
            ? GetWindowThreadProcessId(window, &processId) : 0;
        if (!threadId || processId != GetCurrentProcessId()) {
            // A destroyed/replaced taskbar window cannot call this subclass again.
            return;
        }
        Wh_Log(L"TRAYKEEPER_RESTORE_RETRY_STOP_PENDING hwnd=%p error=%lu action=wait-for-subclass-removal",
               window, GetLastError());
        Sleep(50);
    }
}

bool AdoptNewIconAtWindowsDefault(
    const std::wstring& targetKey,
    const std::vector<std::wstring>& canonicalSnapshot,
    const LiveOverflowSnapshot& overflow,
    bool* persisted
) {
    if (
        targetKey.empty() ||
        !overflow.valid ||
        !overflow.targetFound ||
        overflow.targetIndex >=
            overflow.entries.size()
    ) {
        return false;
    }

    std::wstring precedingKey;
    std::wstring followingKey;

    for (
        unsigned int index =
            overflow.targetIndex;
        index >
            0;
        index--
    ) {
        const LiveOverflowEntry& entry =
            overflow.entries[
                index -
                1
            ];

        if (
            !entry.uniqueLogical ||
            entry.logicalKey.empty()
        ) {
            continue;
        }

        if (
            std::find(
                canonicalSnapshot.begin(),
                canonicalSnapshot.end(),
                entry.logicalKey
            ) !=
                canonicalSnapshot.end()
        ) {
            precedingKey =
                entry.logicalKey;

            break;
        }
    }

    for (
        unsigned int index =
            overflow.targetIndex +
            1;
        index <
            overflow.entries.size();
        index++
    ) {
        const LiveOverflowEntry& entry =
            overflow.entries[index];

        if (
            !entry.uniqueLogical ||
            entry.logicalKey.empty()
        ) {
            continue;
        }

        if (
            std::find(
                canonicalSnapshot.begin(),
                canonicalSnapshot.end(),
                entry.logicalKey
            ) !=
                canonicalSnapshot.end()
        ) {
            followingKey =
                entry.logicalKey;

            break;
        }
    }

    if (
        precedingKey.empty() &&
        followingKey.empty()
    ) {
        return false;
    }

    std::lock_guard<std::mutex> lock(
        g_canonicalMutex
    );

    if (
        ContainsCanonicalKeyLocked(
            targetKey
        )
    ) {
        if (persisted) {
            *persisted =
                true;
        }

        return true;
    }

    auto precedingIterator =
        precedingKey.empty()
            ? g_canonicalOrder.end()
            : std::find(
                  g_canonicalOrder.begin(),
                  g_canonicalOrder.end(),
                  precedingKey
              );

    auto followingIterator =
        followingKey.empty()
            ? g_canonicalOrder.end()
            : std::find(
                  g_canonicalOrder.begin(),
                  g_canonicalOrder.end(),
                  followingKey
              );

    if (
        precedingIterator !=
            g_canonicalOrder.end() &&
        followingIterator !=
            g_canonicalOrder.end() &&
        std::distance(
            g_canonicalOrder.begin(),
            precedingIterator
        ) >=
            std::distance(
                g_canonicalOrder.begin(),
                followingIterator
            )
    ) {
        return false;
    }

    if (
        precedingIterator !=
        g_canonicalOrder.end()
    ) {
        g_canonicalOrder.insert(
            std::next(
                precedingIterator
            ),
            targetKey
        );
    }
    else if (
        followingIterator !=
        g_canonicalOrder.end()
    ) {
        g_canonicalOrder.insert(
            followingIterator,
            targetKey
        );
    }
    else {
        return false;
    }

    const bool writeSucceeded =
        PersistCanonicalOrderLocked();
    if (!writeSucceeded) {
        g_canonicalOrder = g_persistedCanonicalOrder;
    }

    if (persisted) {
        *persisted =
            writeSucceeded;
    }

    return writeSucceeded;
}

bool AdoptNewIconFromUiOrder(
    const std::wstring& targetKey,
    std::uint64_t windowsIdentity,
    bool* persisted
) {
    const UIOrderSnapshot snapshot =
        CaptureUIOrderSnapshot();

    if (
        !snapshot.valid
    ) {
        return false;
    }

    const std::vector<LogicalSnapshotEntry> logical =
        BuildLogicalSnapshot(
            snapshot
        );

    const std::vector<std::wstring> canonical =
        GetCanonicalOrderSnapshot();

    std::size_t targetIndex =
        logical.size();

    for (
        std::size_t index = 0;
        index <
            logical.size();
        index++
    ) {
        const LogicalSnapshotEntry& entry =
            logical[index];

        if (
            entry.identity ==
                windowsIdentity &&
            entry.unique &&
            entry.key ==
                targetKey
        ) {
            targetIndex =
                index;

            break;
        }
    }

    if (
        targetIndex ==
        logical.size()
    ) {
        return false;
    }

    std::wstring precedingKey;
    std::wstring followingKey;

    for (
        std::size_t index =
            targetIndex;
        index >
            0;
        index--
    ) {
        const LogicalSnapshotEntry& candidate =
            logical[
                index -
                1
            ];

        if (
            candidate.unique &&
            !candidate.key.empty() &&
            std::find(
                canonical.begin(),
                canonical.end(),
                candidate.key
            ) !=
                canonical.end()
        ) {
            precedingKey =
                candidate.key;

            break;
        }
    }

    for (
        std::size_t index =
            targetIndex +
            1;
        index <
            logical.size();
        index++
    ) {
        const LogicalSnapshotEntry& candidate =
            logical[index];

        if (
            candidate.unique &&
            !candidate.key.empty() &&
            std::find(
                canonical.begin(),
                canonical.end(),
                candidate.key
            ) !=
                canonical.end()
        ) {
            followingKey =
                candidate.key;

            break;
        }
    }

    if (
        precedingKey.empty() &&
        followingKey.empty()
    ) {
        return false;
    }

    std::lock_guard<std::mutex> lock(
        g_canonicalMutex
    );

    if (
        ContainsCanonicalKeyLocked(
            targetKey
        )
    ) {
        if (persisted) {
            *persisted =
                true;
        }

        return true;
    }

    auto precedingIterator =
        precedingKey.empty()
            ? g_canonicalOrder.end()
            : std::find(
                  g_canonicalOrder.begin(),
                  g_canonicalOrder.end(),
                  precedingKey
              );

    auto followingIterator =
        followingKey.empty()
            ? g_canonicalOrder.end()
            : std::find(
                  g_canonicalOrder.begin(),
                  g_canonicalOrder.end(),
                  followingKey
              );

    if (
        precedingIterator !=
            g_canonicalOrder.end() &&
        followingIterator !=
            g_canonicalOrder.end() &&
        precedingIterator >=
            followingIterator
    ) {
        return false;
    }

    if (
        precedingIterator !=
        g_canonicalOrder.end()
    ) {
        g_canonicalOrder.insert(
            std::next(
                precedingIterator
            ),
            targetKey
        );
    }
    else if (
        followingIterator !=
        g_canonicalOrder.end()
    ) {
        g_canonicalOrder.insert(
            followingIterator,
            targetKey
        );
    }
    else {
        return false;
    }

    const bool writeSucceeded =
        PersistCanonicalOrderLocked();
    if (!writeSucceeded) {
        g_canonicalOrder = g_persistedCanonicalOrder;
    }

    if (persisted) {
        *persisted =
            writeSucceeded;
    }

    return writeSucceeded;
}
void HandleNewIcon(
    void* manager,
    const LiveIdentityMapping& targetMapping,
    const std::wstring& targetKey,
    const std::vector<std::wstring>& canonical,
    unsigned long long observation,
    unsigned long long newIcon
) {
    const NewIconBehavior behavior =
        static_cast<NewIconBehavior>(
            g_traykeeperNewIconBehavior.load(
                std::memory_order_acquire
            )
        );

    if (behavior == NewIconBehavior::PlaceAtEnd) {
        Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DISPATCH "
               L"identity=%llu key=\"%s\" branch=place-at-end",
               static_cast<unsigned long long>(
                   targetMapping.windowsIdentity),
               targetKey.c_str());
        const auto result = AttemptNewIconPlaceAtEnd(
            manager, targetMapping, targetKey, 0, 1, false);
        Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DISPATCH_END "
               L"identity=%llu result=%s",
               static_cast<unsigned long long>(
                   targetMapping.windowsIdentity),
               result == NewIconPlacementAttemptResult::Succeeded
                   ? L"succeeded"
                   : L"retry");
        if (result == NewIconPlacementAttemptResult::Retry) {
            const bool scheduled = SchedulePendingNewIconPlacement(
                manager, targetMapping, targetKey,
                L"initial-collection-state-not-ready");
            DWORD promoted = 0;
            const bool hasPromoted = QueryPromotedValue(
                targetMapping.windowsIdentity, &promoted);
            Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_SKIP "
                   L"observation=%llu newIcon=%llu windowsIdentity=%llu "
                   L"key=\"%s\" visibleAddPath=1 IsPromoted=%s%lu "
                   L"behavior=place-at-end action=\"%s\" "
                   L"reason=\"initial-placement-not-ready\"",
                   observation, newIcon,
                   static_cast<unsigned long long>(
                       targetMapping.windowsIdentity),
                   targetKey.c_str(), hasPromoted ? L"" : L"<missing>/",
                   hasPromoted ? promoted : 0,
                   scheduled ? L"deferred-retry" : L"leave-windows-default");
        }
        return;
    }

    const LiveOverflowSnapshot before =
        CaptureLiveOverflowSnapshot(
            targetMapping.resolvedIcon.get()
        );

    if (
        !before.valid ||
        !before.targetFound ||
        CountOverflowLogicalKey(
            before,
            targetKey
        ) !=
            1
    ) {
        const wchar_t* skipReason = !before.valid
            ? L"overflow-snapshot-unavailable"
            : (!before.targetFound
                ? L"target-not-found-in-overflow-collection"
                : L"logical-key-not-unique-in-overflow-collection");
        DWORD promoted = 0;
        const bool hasPromoted = QueryPromotedValue(
            targetMapping.windowsIdentity, &promoted);
        Wh_Log(
            L"TRAYKEEPER_DIAG_NEW_ICON_SKIP "
            L"observation=%llu "
            L"newIcon=%llu "
            L"windowsIdentity=%llu "
            L"key=\"%s\" "
            L"visibleAddPath=1 "
            L"targetFoundInOverflow=%d "
            L"overflowSnapshotValid=%d "
            L"IsPromoted=%s%lu "
            L"behavior=%s "
            L"action=\"leave-windows-default\" "
            L"reason=\"%s\"",
            observation,
            newIcon,
            static_cast<unsigned long long>(
                targetMapping.windowsIdentity
            ),
            targetKey.c_str(),
            before.targetFound ? 1 : 0,
            before.valid ? 1 : 0,
            hasPromoted ? L"" : L"<missing>/",
            hasPromoted ? promoted : 0,
            behavior ==
                    NewIconBehavior::PlaceAtEnd
                ? L"place-at-end"
                : L"windows-default",
            skipReason
        );

        return;
    }

    if (
        behavior ==
        NewIconBehavior::WindowsDefault
    ) {
        bool persisted =
            false;

        bool adopted =
            AdoptNewIconAtWindowsDefault(
                targetKey,
                canonical,
                before,
                &persisted
            );

        const wchar_t* adoptionSource =
            adopted
                ? L"live-overflow"
                : L"none";

        if (
            !adopted
        ) {
            adopted =
                AdoptNewIconFromUiOrder(
                    targetKey,
                    targetMapping.windowsIdentity,
                    &persisted
                );

            if (
                adopted
            ) {
                adoptionSource =
                    L"ui-order";
            }
        }

        Wh_Log(
            L"TRAYKEEPER_NEW_ICON "
            L"observation=%llu "
            L"newIcon=%llu "
            L"windowsIdentity=%llu "
            L"behavior=windows-default "
            L"action=\"keep-current\" "
            L"targetIndex=%u "
            L"adopted=%d "
            L"persisted=%d "
            L"adoptionSource=%s",
            observation,
            newIcon,
            static_cast<unsigned long long>(
                targetMapping.windowsIdentity
            ),
            before.targetIndex,
            adopted
                ? 1
                : 0,
            persisted
                ? 1
                : 0,
            adoptionSource
        );

        return;
    }

    if (
        before.size ==
        0
    ) {
        return;
    }

    const unsigned int desiredIndex =
        before.size -
        1;

    bool moveAttempted =
        false;

    bool moveVerified =
        before.targetIndex ==
        desiredIndex;

    if (
        !moveVerified &&
        ((manager && NotificationAreaIconManager_MoveIcon) ||
         g_pendingRetryTaskbarModel5) &&
        targetMapping.resolvedIcon.get()
    ) {
        moveAttempted =
            true;

        MarkInternalMoveWindow(targetMapping.windowsIdentity);
        DWORD promotedBefore = 0;
        const bool hasPromotedBefore = QueryPromotedValue(
            targetMapping.windowsIdentity, &promotedBefore);
        Wh_Log(L"TRAYKEEPER_DIAG_INTERNAL_MOVE_BEGIN kind=new-icon-place-at-end identity=%llu key=\"%s\" location=%d requestedIndex=%u IsPromoted=%s%lu",
               static_cast<unsigned long long>(targetMapping.windowsIdentity),
               targetKey.c_str(), kOverflowLocation, desiredIndex,
               hasPromotedBefore ? L"" : L"<missing>/",
               hasPromotedBefore ? promotedBefore : 0);

        g_internalMoveDepth++;
        moveAttempted = MoveTaskbarIconThroughCurrentContext(
            manager, targetMapping.resolvedIcon.get(), kOverflowLocation, desiredIndex);
        g_internalMoveDepth--;

        const LiveOverflowSnapshot after =
            CaptureLiveOverflowSnapshot(
                targetMapping.resolvedIcon.get()
            );

        DWORD promotedAfter = 0;
        const bool hasPromotedAfter = QueryPromotedValue(
            targetMapping.windowsIdentity, &promotedAfter);
        Wh_Log(L"TRAYKEEPER_DIAG_INTERNAL_MOVE_END kind=new-icon-place-at-end identity=%llu key=\"%s\" targetFound=%d targetIndex=%u count=%u IsPromoted=%s%lu",
               static_cast<unsigned long long>(targetMapping.windowsIdentity),
               targetKey.c_str(), after.targetFound ? 1 : 0,
               after.targetIndex, after.size,
               hasPromotedAfter ? L"" : L"<missing>/",
               hasPromotedAfter ? promotedAfter : 0);

        moveVerified =
            after.valid &&
            after.targetFound &&
            CountOverflowLogicalKey(
                after,
                targetKey
            ) ==
                1 &&
            after.size >
                0 &&
            after.targetIndex ==
                after.size -
                1;
    }

    bool persisted =
        false;

    const bool adopted =
        moveVerified &&
        AppendNewCanonicalKeyAtEnd(
            targetKey,
            &persisted
        );

    Wh_Log(
        L"TRAYKEEPER_NEW_ICON "
        L"observation=%llu "
        L"newIcon=%llu "
        L"windowsIdentity=%llu "
        L"behavior=place-at-end "
        L"action=\"place-at-end\" "
        L"beforeIndex=%u "
        L"requestedIndex=%u "
        L"moveAttempted=%d "
        L"verified=%d "
        L"adopted=%d "
        L"persisted=%d",
        observation,
        newIcon,
        static_cast<unsigned long long>(
            targetMapping.windowsIdentity
        ),
        before.targetIndex,
        desiredIndex,
        moveAttempted
            ? 1
            : 0,
        moveVerified
            ? 1
            : 0,
        adopted
            ? 1
            : 0,
        persisted
            ? 1
            : 0
    );
}
void RecordRestoreObservationSkip(
    const wchar_t* reason,
    std::uint64_t windowsIdentity
) {
    const unsigned long long skip =
        g_restoreSkipCount.fetch_add(
            1,
            std::memory_order_relaxed
        ) +
        1;

    Wh_Log(
        L"TRAYKEEPER_RESTORE_OBSERVATION_SKIPPED "
        L"skip=%llu "
        L"reason=\"%s\" "
        L"windowsIdentity=%llu",
        skip,
        reason,
        static_cast<unsigned long long>(
            windowsIdentity
        )
    );
}

NewIconPlacementAttemptResult DeferCanonicalRestore(
    void* manager,
    const LiveIdentityMapping& mapping,
    const std::wstring& key,
    const LiveOverflowSnapshot& snapshot,
    const wchar_t* reason,
    bool precedingFound,
    bool followingFound,
    bool deferredAttempt
) {
    if (deferredAttempt) {
        return NewIconPlacementAttemptResult::Retry;
    }

    const bool scheduled = SchedulePendingNewIconPlacement(
        manager, mapping, key, reason, true, &snapshot,
        precedingFound, followingFound);
    if (!scheduled) {
        Wh_Log(L"TRAYKEEPER_RESTORE_DEFERRED_NOT_SCHEDULED "
               L"identity=%llu key=\"%s\" reason=\"%s\" "
               L"entries=%u mappedEntries=%u precedingFound=%d "
               L"followingFound=%d action=leave-current-position",
               static_cast<unsigned long long>(mapping.windowsIdentity),
               key.c_str(), reason ? reason : L"insufficient-evidence",
               snapshot.size, snapshot.mappedEntries,
               precedingFound ? 1 : 0, followingFound ? 1 : 0);
        return NewIconPlacementAttemptResult::Succeeded;
    }

    return NewIconPlacementAttemptResult::Retry;
}

NewIconPlacementAttemptResult RestoreCanonicalRelation(
    void* manager,
    std::uintptr_t implementationAddress,
    bool deferredAttempt,
    std::uint64_t pendingGeneration
) {
    if (
        g_internalMoveDepth !=
            0 ||
        g_taskbarMoveDepth !=
            0 ||
        static_cast<OrderingBehavior>(
            g_traykeeperOrderingBehavior.load(
                std::memory_order_acquire
            )
        ) !=
            OrderingBehavior::PreserveManual
    ) {
        return NewIconPlacementAttemptResult::Succeeded;
    }

    const unsigned long long observation =
        g_restoreObservationCount.fetch_add(
            1,
            std::memory_order_relaxed
        ) +
        1;

    LiveIdentityMapping targetMapping;

    if (
        !LookupLiveMappingByImplementation(
            implementationAddress,
            &targetMapping
        )
    ) {
        RecordRestoreObservationSkip(
            L"target-live-map-not-found",
            0
        );

        return NewIconPlacementAttemptResult::Succeeded;
    }

    const std::wstring targetKey =
        BuildLogicalKey(
            targetMapping.windowsIdentity
        );

    if (
        targetKey.empty()
    ) {
        RecordRestoreObservationSkip(
            L"target-logical-key-unsupported",
            targetMapping.windowsIdentity
        );

        return NewIconPlacementAttemptResult::Succeeded;
    }

    if (!deferredAttempt) {
        TryMigrateCanonicalIdentityForLiveKey(targetKey);
    }

    std::vector<std::wstring> canonical =
        GetCanonicalOrderSnapshot();

    auto canonicalTarget =
        std::find(
            canonical.begin(),
            canonical.end(),
            targetKey
        );
    const bool exactCanonicalMatch = canonicalTarget != canonical.end();
    const unsigned int exactOccurrences = static_cast<unsigned int>(
        std::count(canonical.begin(), canonical.end(), targetKey));
    if (exactOccurrences > 1) {
        Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" reason=duplicate-exact-v200-key candidates=%u action=leave-untouched",
               static_cast<unsigned long long>(targetMapping.windowsIdentity),
               targetKey.c_str(), exactOccurrences);
        RecordRestoreObservationSkip(L"canonical-target-key-not-unique",
                                     targetMapping.windowsIdentity);
        return NewIconPlacementAttemptResult::Succeeded;
    }

    unsigned int packagedAliasCandidates = 0;
    bool inheritedPackagedUpdate = false;
    DWORD priorPromoted = 0;
    std::size_t inheritedCanonicalIndex = 0;
    std::wstring inheritedPriorKey;
    if (!exactCanonicalMatch) {
        // Upstream's continuity analyzer contributes GUID, package UID and
        // volatile UID evidence. TrayKeeper's canonical slot and strict
        // registry predecessor check below remain authoritative: continuity
        // evidence is never enough on its own to rewrite V200.
        std::wstring continuityPriorKey;
        std::size_t continuityPriorIndex = 0;
        ContinuityGroupAnalysis continuityGroup;
        const UIOrderSnapshot identitySnapshot = CaptureUIOrderSnapshot();
        if (identitySnapshot.valid && AnalyzeContinuityGroup(
                targetMapping.windowsIdentity, targetKey,
                BuildLogicalSnapshot(identitySnapshot), canonical,
                &continuityGroup)) {
            if (continuityGroup.ambiguous) {
                Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" reason=upstream-continuity-group-ambiguous action=leave-v200-untouched",
                       static_cast<unsigned long long>(targetMapping.windowsIdentity),
                       targetKey.c_str());
                RecordRestoreObservationSkip(
                    L"continuity-group-ambiguous",
                    targetMapping.windowsIdentity);
                return NewIconPlacementAttemptResult::Succeeded;
            }
            if (continuityGroup.metadataConfirmed &&
                continuityGroup.canonicalMembers == 1 &&
                continuityGroup.earliestCanonicalIndex < canonical.size() &&
                continuityGroup.earliestCanonicalKey != targetKey) {
                continuityPriorKey = continuityGroup.earliestCanonicalKey;
                continuityPriorIndex = continuityGroup.earliestCanonicalIndex;
            }
        }

        std::size_t priorIndex = 0;
        std::wstring priorKey;
        bool uniquePrior = FindUniquePriorPackagedVersion(
            canonical, targetKey, &priorIndex, &priorKey,
            &packagedAliasCandidates);
        if (!uniquePrior && packagedAliasCandidates == 0 &&
            !continuityPriorKey.empty()) {
            // The upstream group can identify a predecessor the older
            // package-only matcher does not classify. Promote it only when
            // TrayKeeper's independent registry lookup identifies the same
            // unique predecessor and visibility record.
            std::uint64_t registryIdentity = 0;
            std::wstring registryKey;
            DWORD registryPromoted = 0;
            const auto registryResult = FindUniqueRegistryPriorPackagedVersion(
                targetMapping.windowsIdentity, targetKey, &registryIdentity,
                &registryKey, &registryPromoted);
            if (registryResult ==
                    PriorPackagedVersionLookupResult::UniquePriorVersion &&
                registryKey == continuityPriorKey &&
                continuityPriorIndex < canonical.size() &&
                canonical[continuityPriorIndex] == continuityPriorKey) {
                priorIndex = continuityPriorIndex;
                priorKey = continuityPriorKey;
                priorPromoted = registryPromoted;
                uniquePrior = true;
                Wh_Log(L"TRAYKEEPER_CONTINUITY_PREDECESSOR_CONFIRMED identity=%llu key=\"%s\" priorKey=\"%s\" priorIdentity=%llu canonicalIndex=%llu evidence=upstream-group+unique-registry-prior",
                       static_cast<unsigned long long>(targetMapping.windowsIdentity),
                       targetKey.c_str(), priorKey.c_str(),
                       static_cast<unsigned long long>(registryIdentity),
                       static_cast<unsigned long long>(priorIndex));
            } else {
                Wh_Log(L"TRAYKEEPER_CONTINUITY_PREDECESSOR_REJECTED identity=%llu key=\"%s\" candidate=\"%s\" registryKey=\"%s\" registryResult=%u action=leave-v200-untouched",
                       static_cast<unsigned long long>(targetMapping.windowsIdentity),
                       targetKey.c_str(), continuityPriorKey.c_str(),
                       registryKey.c_str(), static_cast<unsigned int>(registryResult));
            }
        }
        if (uniquePrior) {
            if (!continuityPriorKey.empty() && priorKey != continuityPriorKey) {
                Wh_Log(L"TRAYKEEPER_CONTINUITY_PREDECESSOR_REJECTED identity=%llu key=\"%s\" canonicalKey=\"%s\" upstreamKey=\"%s\" reason=independent-predecessors-disagree action=leave-v200-untouched",
                       static_cast<unsigned long long>(targetMapping.windowsIdentity),
                       targetKey.c_str(), priorKey.c_str(),
                       continuityPriorKey.c_str());
                RecordRestoreObservationSkip(
                    L"continuity-predecessors-disagree",
                    targetMapping.windowsIdentity);
                return NewIconPlacementAttemptResult::Succeeded;
            }
            std::uint64_t priorIdentity = 0;
            std::wstring registryPriorKey;
            const PriorPackagedVersionLookupResult registryPriorResult =
                FindUniqueRegistryPriorPackagedVersion(
                    targetMapping.windowsIdentity, targetKey,
                    &priorIdentity, &registryPriorKey, &priorPromoted);
            if (registryPriorResult !=
                PriorPackagedVersionLookupResult::UniquePriorVersion) {
                Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" priorCanonicalKey=\"%s\" reason=%s action=leave-untouched",
                       static_cast<unsigned long long>(targetMapping.windowsIdentity),
                       targetKey.c_str(), priorKey.c_str(),
                       registryPriorResult ==
                               PriorPackagedVersionLookupResult::NoPriorVersion
                           ? L"no-prior-registry-version"
                           : L"prior-registry-evidence-ambiguous-or-incomplete");
                return NewIconPlacementAttemptResult::Succeeded;
            }
            if (registryPriorKey != priorKey) {
                Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" priorCanonicalKey=\"%s\" priorRegistryKey=\"%s\" reason=canonical-and-registry-prior-identity-mismatch action=leave-v200-slot-untouched-no-visibility-restore-no-new-icon-placement",
                       static_cast<unsigned long long>(targetMapping.windowsIdentity),
                       targetKey.c_str(), priorKey.c_str(),
                       registryPriorKey.c_str());
                RecordRestoreObservationSkip(
                    L"canonical-registry-prior-identity-mismatch",
                    targetMapping.windowsIdentity);
                return NewIconPlacementAttemptResult::Succeeded;
            }
            canonical[priorIndex] = targetKey;
            canonicalTarget = canonical.begin() + priorIndex;
            inheritedPackagedUpdate = true;
            inheritedCanonicalIndex = priorIndex;
            inheritedPriorKey = priorKey;
            Wh_Log(L"TRAYKEEPER_UPDATE_ALIAS_SELECTED identity=%llu key=\"%s\" priorCanonicalKey=\"%s\" registryPriorKey=\"%s\" priorRegistryIdentity=%llu canonicalIndex=%llu priorIsPromoted=%lu evidence=uid+package-family+executable-relative-path+unique-prior-version",
                   static_cast<unsigned long long>(targetMapping.windowsIdentity),
                   targetKey.c_str(), priorKey.c_str(), registryPriorKey.c_str(),
                   static_cast<unsigned long long>(priorIdentity),
                   static_cast<unsigned long long>(priorIndex), priorPromoted);
        } else if (packagedAliasCandidates != 0) {
            Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" reason=prior-packaged-version-ambiguous candidates=%u action=leave-untouched-no-new-icon-placement",
                   static_cast<unsigned long long>(targetMapping.windowsIdentity),
                   targetKey.c_str(), packagedAliasCandidates);
            RecordRestoreObservationSkip(L"prior-packaged-version-ambiguous",
                                         targetMapping.windowsIdentity);
            return NewIconPlacementAttemptResult::Succeeded;
        } else {
            PackagedIconCanonicalIdentity packagedIdentity;
            if (GetPackagedIconCanonicalIdentity(targetKey,
                                                  &packagedIdentity)) {
                std::uint64_t priorIdentity = 0;
                std::wstring priorRegistryKey;
                DWORD priorVisibility = 0;
                const PriorPackagedVersionLookupResult priorLookupResult =
                    FindUniqueRegistryPriorPackagedVersion(
                        targetMapping.windowsIdentity, targetKey,
                        &priorIdentity, &priorRegistryKey, &priorVisibility);
                if (priorLookupResult !=
                    PriorPackagedVersionLookupResult::NoPriorVersion) {
                    const bool uniquePrior = priorLookupResult ==
                        PriorPackagedVersionLookupResult::UniquePriorVersion;
                    Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" priorRegistryKey=\"%s\" priorRegistryIdentity=%llu reason=%s action=leave-untouched-no-new-icon-placement",
                           static_cast<unsigned long long>(targetMapping.windowsIdentity),
                           targetKey.c_str(), priorRegistryKey.c_str(),
                           static_cast<unsigned long long>(priorIdentity),
                           uniquePrior
                               ? L"update-detected-without-unique-v200-slot"
                               : L"prior-registry-evidence-ambiguous-or-incomplete");
                    RecordRestoreObservationSkip(
                        uniquePrior
                            ? L"packaged-update-without-canonical-slot"
                            : L"prior-packaged-version-lookup-incomplete",
                        targetMapping.windowsIdentity);
                    return NewIconPlacementAttemptResult::Succeeded;
                }
            }
        }
        PackagedIconCanonicalIdentity targetPackageIdentity;
        if (GetPackagedIconCanonicalIdentity(
                targetKey, &targetPackageIdentity)) {
            Wh_Log(L"TRAYKEEPER_PACKAGED_CANONICAL_ALIAS "
                   L"identity=%llu key=\"%s\" outcome=%s "
                   L"candidates=%u canonicalKey=\"%s\" "
                   L"evidence=uid+package-family+package-relative-path",
                   static_cast<unsigned long long>(
                       targetMapping.windowsIdentity),
                   targetKey.c_str(),
                   inheritedPackagedUpdate ? L"unique-prior-version-inherited"
                       : (packagedAliasCandidates > 0 ? L"ambiguous"
                                                      : L"no-match"),
                   packagedAliasCandidates,
                   canonicalTarget != canonical.end()
                       ? canonicalTarget->c_str()
                       : L"none");
        }

        // A per-icon GUID separates version-specific registry identities.
        // A single legacy V200 family slot can be adopted in place; duplicate
        // slots remain ambiguous and must not be assigned to an arbitrary GUID.
        if (targetKey.compare(0, 5, L"guid:") == 0) {
            const std::wstring targetSubkey = MakeTrayEntrySubkey(
                targetMapping.windowsIdentity);
            const std::wstring packageFamily = BuildPackageFamilyKey(
                QueryStringValue(targetSubkey, L"ExecutablePath"));
            if (!packageFamily.empty()) {
                const unsigned int legacyCount = static_cast<unsigned int>(
                    std::count(canonical.begin(), canonical.end(), packageFamily));
                if (legacyCount != 0) {
                    std::size_t legacyIndex = static_cast<std::size_t>(
                        std::distance(canonical.begin(), std::find(
                            canonical.begin(), canonical.end(), packageFamily)));
                    unsigned int liveFamilyIdentities = 0;
                    bool targetIdentityFound = false;
                    const bool registryEvidenceComplete =
                        CountLivePackageFamilyIdentities(
                            targetMapping.windowsIdentity, packageFamily,
                            &liveFamilyIdentities, &targetIdentityFound);
                    if (legacyCount == 1 && registryEvidenceComplete &&
                        liveFamilyIdentities == 1 && targetIdentityFound &&
                        ReplaceCanonicalKeyAtIndex(
                            legacyIndex, packageFamily, targetKey)) {
                        canonical[legacyIndex] = targetKey;
                        canonicalTarget = canonical.begin() + legacyIndex;
                        Wh_Log(L"TRAYKEEPER_LEGACY_PACKAGE_SLOT_ADOPTED identity=%llu key=\"%s\" legacyKey=\"%s\" canonicalIndex=%llu liveFamilyIdentities=%u evidence=single-v200-slot+unique-live-package-family-identity+per-icon-guid action=slot-replaced-in-place",
                               static_cast<unsigned long long>(targetMapping.windowsIdentity),
                               targetKey.c_str(), packageFamily.c_str(),
                               static_cast<unsigned long long>(legacyIndex),
                               liveFamilyIdentities);
                    } else {
                        const wchar_t* rejectionReason =
                            legacyCount > 1
                                ? L"legacy-package-family-is-not-per-icon"
                                : (!registryEvidenceComplete
                                    ? L"legacy-package-family-live-registry-evidence-incomplete"
                                    : (liveFamilyIdentities != 1 ||
                                       !targetIdentityFound
                                        ? L"legacy-package-family-live-registry-not-unique"
                                        : L"legacy-package-family-slot-replacement-failed"));
                        Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" legacyKey=\"%s\" reason=%s v200Candidates=%u liveFamilyIdentities=%u targetIdentityFound=%d registryEvidenceComplete=%d action=leave-untouched-no-new-icon-placement",
                               static_cast<unsigned long long>(targetMapping.windowsIdentity),
                               targetKey.c_str(), packageFamily.c_str(),
                               rejectionReason, legacyCount,
                               liveFamilyIdentities, targetIdentityFound ? 1 : 0,
                               registryEvidenceComplete ? 1 : 0);
                        RecordRestoreObservationSkip(
                            L"legacy-package-family-identity-ambiguous",
                            targetMapping.windowsIdentity);
                        return NewIconPlacementAttemptResult::Succeeded;
                    }
                } else {
                    std::uint64_t priorIdentity = 0;
                    std::wstring priorKey;
                    DWORD promoted = 0;
                    const PriorPackagedVersionLookupResult priorLookupResult =
                        FindUniqueRegistryPriorPackagedVersion(
                            targetMapping.windowsIdentity, targetKey,
                            &priorIdentity, &priorKey, &promoted);
                    if (priorLookupResult ==
                        PriorPackagedVersionLookupResult::Rejected) {
                        Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" reason=prior-guid-registry-evidence-ambiguous-or-incomplete action=leave-untouched-no-new-icon-placement",
                               static_cast<unsigned long long>(targetMapping.windowsIdentity),
                               targetKey.c_str());
                        RecordRestoreObservationSkip(
                            L"prior-guid-registry-lookup-incomplete",
                            targetMapping.windowsIdentity);
                        return NewIconPlacementAttemptResult::Succeeded;
                    }
                    if (priorLookupResult ==
                        PriorPackagedVersionLookupResult::UniquePriorVersion) {
                        const unsigned int priorKeyOccurrences =
                            static_cast<unsigned int>(std::count(
                                canonical.begin(), canonical.end(), priorKey));
                        if (priorKeyOccurrences != 1) {
                            Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" priorKey=\"%s\" reason=%s canonicalOccurrences=%u action=leave-untouched-no-new-icon-placement",
                                   static_cast<unsigned long long>(targetMapping.windowsIdentity),
                                   targetKey.c_str(), priorKey.c_str(),
                                   L"prior-guid-not-unique-in-v200",
                                   priorKeyOccurrences);
                            RecordRestoreObservationSkip(
                                L"prior-guid-packaged-version-ambiguous",
                                targetMapping.windowsIdentity);
                            return NewIconPlacementAttemptResult::Succeeded;
                        }
                        inheritedPackagedUpdate = true;
                        inheritedCanonicalIndex = static_cast<std::size_t>(
                            std::distance(canonical.begin(), std::find(
                                canonical.begin(), canonical.end(), priorKey)));
                        inheritedPriorKey = priorKey;
                        priorPromoted = promoted;
                        canonical[inheritedCanonicalIndex] = targetKey;
                        canonicalTarget = canonical.begin() +
                            inheritedCanonicalIndex;
                        Wh_Log(L"TRAYKEEPER_UPDATE_ALIAS_SELECTED identity=%llu key=\"%s\" priorKey=\"%s\" priorRegistryIdentity=%llu canonicalIndex=%llu priorIsPromoted=%lu evidence=package-family+executable-relative-path+latest-unique-version+per-icon-guid",
                               static_cast<unsigned long long>(targetMapping.windowsIdentity),
                               targetKey.c_str(), priorKey.c_str(),
                               static_cast<unsigned long long>(priorIdentity),
                               static_cast<unsigned long long>(inheritedCanonicalIndex),
                               priorPromoted);
                    }
                }
            }
        }
    }

    Wh_Log(L"TRAYKEEPER_DIAG_CANONICAL_CLASSIFICATION "
           L"identity=%llu key=\"%s\" keyPresent=%d matchType=%s "
           L"canonicalKey=\"%s\" canonicalCount=%llu",
           static_cast<unsigned long long>(targetMapping.windowsIdentity),
           targetKey.c_str(),
           canonicalTarget != canonical.end() ? 1 : 0,
           canonicalTarget == canonical.end()
               ? L"none"
               : (exactCanonicalMatch ? L"exact"
                                      : L"packaged-alias"),
           canonicalTarget != canonical.end()
               ? canonicalTarget->c_str()
               : L"none",
           static_cast<unsigned long long>(canonical.size()));

    if (
        canonicalTarget ==
        canonical.end()
    ) {
        const unsigned long long newIcon =
            g_restoreNewIconCount.fetch_add(
                1,
                std::memory_order_relaxed
            ) +
            1;

        HandleNewIcon(
            manager,
            targetMapping,
            targetKey,
            canonical,
            observation,
            newIcon
        );

        return NewIconPlacementAttemptResult::Succeeded;
    }

    if (inheritedPackagedUpdate) {
        if (!RestoreUpdatedIconVisibility(
                manager, targetMapping, targetKey, canonical,
                inheritedCanonicalIndex, priorPromoted)) {
            RecordRestoreObservationSkip(
                L"updated-icon-prior-visibility-restore-failed",
                targetMapping.windowsIdentity);
            return NewIconPlacementAttemptResult::Succeeded;
        }
        if (!ReplaceCanonicalKeyAtIndex(
                inheritedCanonicalIndex, inheritedPriorKey, targetKey)) {
            Wh_Log(L"TRAYKEEPER_IDENTITY_MATCH_REJECT identity=%llu key=\"%s\" priorKey=\"%s\" reason=v200-slot-replacement-failed action=leave-canonical-entry-intact",
                   static_cast<unsigned long long>(targetMapping.windowsIdentity),
                   targetKey.c_str(), inheritedPriorKey.c_str());
            return NewIconPlacementAttemptResult::Succeeded;
        }
        Wh_Log(L"TRAYKEEPER_IDENTITY_UPDATE_INHERITED identity=%llu key=\"%s\" priorKey=\"%s\" canonicalIndex=%llu priorIsPromoted=%lu action=v200-slot-replaced-after-visibility-verified",
               static_cast<unsigned long long>(targetMapping.windowsIdentity),
               targetKey.c_str(), inheritedPriorKey.c_str(),
               static_cast<unsigned long long>(inheritedCanonicalIndex),
               priorPromoted);
        if (priorPromoted != 0) {
            // The visible-list placement above also uses canonical neighbors;
            // do not send this update through overflow restoration.
            return NewIconPlacementAttemptResult::Succeeded;
        }
    }

    const unsigned long long candidate =
        g_restoreKnownCandidateCount.fetch_add(
            1,
            std::memory_order_relaxed
        ) +
        1;

    const std::size_t canonicalIndex =
        static_cast<std::size_t>(
            std::distance(
                canonical.begin(),
                canonicalTarget
            )
        );

    const LiveOverflowSnapshot before =
        CaptureLiveOverflowSnapshot(
            targetMapping.resolvedIcon.get()
        );

    if (
        !before.valid
    ) {
        return DeferCanonicalRestore(
            manager, targetMapping, targetKey, before,
            L"overflow-snapshot-unavailable", false, false,
            deferredAttempt);
    }

    if (
        !before.targetFound
    ) {
        return DeferCanonicalRestore(
            manager, targetMapping, targetKey, before,
            L"target-not-in-overflow", false, false, deferredAttempt);
    }

    if (
        CountOverflowLogicalKey(
            before,
            targetKey
        ) !=
            1
    ) {
        return DeferCanonicalRestore(
            manager, targetMapping, targetKey, before,
            L"target-logical-key-not-unique-in-overflow",
            false, false, deferredAttempt);
    }

    bool precedingFound =
        false;
    bool precedingAmbiguous =
        false;

    unsigned int precedingIndex =
        0;

    std::wstring precedingKey;

    for (
        std::size_t index = canonicalIndex;
        index >
            0;
        index--
    ) {
        const std::wstring& candidateKey =
            canonical[
                index -
                1
            ];

        const unsigned int occurrences =
            CountOverflowLogicalKey(before, candidateKey);
        if (occurrences > 1) {
            precedingAmbiguous = true;
            break;
        }

        if (occurrences == 1 && FindUniqueOverflowIndexForKey(
                before, candidateKey, &precedingIndex)) {
            precedingFound =
                true;

            precedingKey =
                candidateKey;

            break;
        }
    }

    bool followingFound =
        false;
    bool followingAmbiguous =
        false;

    unsigned int followingIndex =
        0;

    std::wstring followingKey;

    for (
        std::size_t index =
            canonicalIndex +
            1;
        index <
            canonical.size();
        index++
    ) {
        const std::wstring& candidateKey =
            canonical[index];

        const unsigned int occurrences =
            CountOverflowLogicalKey(before, candidateKey);
        if (occurrences > 1) {
            followingAmbiguous = true;
            break;
        }

        if (occurrences == 1 && FindUniqueOverflowIndexForKey(
                before, candidateKey, &followingIndex)) {
            followingFound =
                true;

            followingKey =
                candidateKey;

            break;
        }
    }

    const bool allEntriesMappedAndKeyed =
        before.entries.size() == before.size &&
        before.mappedEntries == before.size &&
        std::all_of(before.entries.begin(), before.entries.end(),
            [](const LiveOverflowEntry& entry) {
                return entry.mapped && !entry.logicalKey.empty();
            });
    if (!allEntriesMappedAndKeyed) {
        return DeferCanonicalRestore(
            manager, targetMapping, targetKey, before,
            L"incomplete-or-unkeyed-overflow-snapshot",
            precedingFound, followingFound, deferredAttempt);
    }

    if (precedingAmbiguous || followingAmbiguous) {
        return DeferCanonicalRestore(
            manager, targetMapping, targetKey, before,
            L"canonical-neighbor-key-not-unique-in-overflow",
            precedingFound, followingFound, deferredAttempt);
    }

    if (
        !precedingFound &&
        !followingFound
    ) {
        return DeferCanonicalRestore(
            manager, targetMapping, targetKey, before,
            L"no-live-canonical-neighbor", false, false,
            deferredAttempt);
    }

    if (
        precedingFound &&
        followingFound &&
        precedingIndex >=
            followingIndex
    ) {
        return DeferCanonicalRestore(
            manager, targetMapping, targetKey, before,
            L"live-neighbor-order-conflicts-with-canonical-order",
            precedingFound, followingFound, deferredAttempt);
    }

    Wh_Log(L"TRAYKEEPER_RESTORE_EVIDENCE_SAFE "
           L"identity=%llu key=\"%s\" reason=%s "
           L"entries=%u mappedEntries=%u precedingFound=%d "
           L"followingFound=%d",
           static_cast<unsigned long long>(targetMapping.windowsIdentity),
           targetKey.c_str(),
           precedingFound && followingFound
               ? L"complete-snapshot-bidirectional-corroboration"
               : L"complete-snapshot-one-sided-overflow-boundary",
           before.size, before.mappedEntries,
           precedingFound ? 1 : 0, followingFound ? 1 : 0);

    const bool relationSatisfied =
        IsCanonicalRelationSatisfied(
            before.targetIndex,
            precedingFound,
            precedingIndex,
            followingFound,
            followingIndex
        );

    unsigned int desiredIndex =
        before.targetIndex;

    if (
        !relationSatisfied
    ) {
        if (
            precedingFound
        ) {
            desiredIndex =
                CalculateImmediatelyAfterIndex(
                    precedingIndex,
                    before.targetIndex,
                    before.size
                );
        }
        else {
            desiredIndex =
                CalculateImmediatelyBeforeIndex(
                    followingIndex,
                    before.targetIndex,
                    before.size
                );
        }
    }

    const bool wouldMove =
        !relationSatisfied &&
        desiredIndex !=
            before.targetIndex;

    Wh_Log(
        L"TRAYKEEPER_RESTORE_OBSERVATION "
        L"observation=%llu "
        L"candidate=%llu "
        L"windowsIdentity=%llu "
        L"canonicalIndex=%llu "
        L"overflowSize=%u "
        L"mappedOverflowEntries=%u "
        L"targetIndex=%u "
        L"precedingFound=%d "
        L"precedingIndex=%u "
        L"followingFound=%d "
        L"followingIndex=%u "
        L"relationSatisfied=%d "
        L"wouldMove=%d "
        L"computedTargetIndex=%u",
        observation,
        candidate,
        static_cast<unsigned long long>(
            targetMapping.windowsIdentity
        ),
        static_cast<unsigned long long>(
            canonicalIndex
        ),
        before.size,
        before.mappedEntries,
        before.targetIndex,
        precedingFound
            ? 1
            : 0,
        precedingIndex,
        followingFound
            ? 1
            : 0,
        followingIndex,
        relationSatisfied
            ? 1
            : 0,
        wouldMove
            ? 1
            : 0,
        desiredIndex
    );

    if (
        !wouldMove
    ) {
        return NewIconPlacementAttemptResult::Succeeded;
    }

    if (
        !manager ||
        !NotificationAreaIconManager_MoveIcon ||
        !targetMapping.resolvedIcon.get()
    ) {
        RecordRestoreObservationSkip(
            L"manager-move-unavailable",
            targetMapping.windowsIdentity
        );

        return NewIconPlacementAttemptResult::Succeeded;
    }

    if (deferredAttempt &&
        !IsPendingNewIconPlacement(targetKey, pendingGeneration)) {
        return NewIconPlacementAttemptResult::Succeeded;
    }

    const unsigned long long move =
        g_restoreMoveAttemptCount.fetch_add(
            1,
            std::memory_order_relaxed
        ) +
        1;

    MarkInternalMoveWindow(targetMapping.windowsIdentity);
    DWORD promotedBefore = 0;
    const bool hasPromotedBefore = QueryPromotedValue(
        targetMapping.windowsIdentity, &promotedBefore);

    Wh_Log(
        L"TRAYKEEPER_DIAG_INTERNAL_MOVE_BEGIN kind=restore "
        L"key=\"%s\" IsPromoted=%s%lu "
        L"TRAYKEEPER_RESTORE_MOVE_BEGIN "
        L"move=%llu "
        L"observation=%llu "
        L"windowsIdentity=%llu "
        L"manager=%p "
        L"iconAbi=%p "
        L"targetIndex=%u "
        L"requestedIndex=%u "
        L"precedingFound=%d "
        L"precedingIndex=%u "
        L"followingFound=%d "
        L"followingIndex=%u",
        targetKey.c_str(),
        hasPromotedBefore ? L"" : L"<missing>/",
        hasPromotedBefore ? promotedBefore : 0,
        move,
        observation,
        static_cast<unsigned long long>(
            targetMapping.windowsIdentity
        ),
        manager,
        targetMapping.resolvedIcon.get(),
        before.targetIndex,
        desiredIndex,
        precedingFound
            ? 1
            : 0,
        precedingIndex,
        followingFound
            ? 1
            : 0,
        followingIndex
    );

    void* iconArgumentStorage =
        targetMapping.resolvedIcon.get();

    g_internalMoveDepth++;

    NotificationAreaIconManager_MoveIcon(
        manager,
        &iconArgumentStorage,
        kOverflowLocation,
        desiredIndex
    );

    g_internalMoveDepth--;

    const LiveOverflowSnapshot after =
        CaptureLiveOverflowSnapshot(
            targetMapping.resolvedIcon.get()
        );

    const bool targetUniqueAfter =
        after.valid &&
        after.targetFound &&
        CountOverflowLogicalKey(
            after,
            targetKey
        ) ==
            1;

    bool precedingFoundAfter =
        false;

    unsigned int precedingIndexAfter =
        0;

    if (
        !precedingKey.empty()
    ) {
        precedingFoundAfter =
            FindUniqueOverflowIndexForKey(
                after,
                precedingKey,
                &precedingIndexAfter
            );
    }

    bool followingFoundAfter =
        false;

    unsigned int followingIndexAfter =
        0;

    if (
        !followingKey.empty()
    ) {
        followingFoundAfter =
            FindUniqueOverflowIndexForKey(
                after,
                followingKey,
                &followingIndexAfter
            );
    }

    const bool expectedNeighborsPresentAfter =
        (
            precedingKey.empty() ||
            precedingFoundAfter
        ) &&
        (
            followingKey.empty() ||
            followingFoundAfter
        );

    const bool neighborConflictAfter =
        precedingFoundAfter &&
        followingFoundAfter &&
        precedingIndexAfter >=
            followingIndexAfter;

    const bool relationRestored =
        targetUniqueAfter &&
        expectedNeighborsPresentAfter &&
        !neighborConflictAfter &&
        IsCanonicalRelationSatisfied(
            after.targetIndex,
            precedingFoundAfter,
            precedingIndexAfter,
            followingFoundAfter,
            followingIndexAfter
        );

    const bool moveObserved =
        after.valid &&
        after.targetFound &&
        after.targetIndex !=
            before.targetIndex;

    if (
        moveObserved
    ) {
        g_restoreMoveObservedCount.fetch_add(
            1,
            std::memory_order_relaxed
        );
    }

    const bool verified =
        moveObserved &&
        relationRestored;

    DWORD promotedAfter = 0;
    const bool hasPromotedAfter = QueryPromotedValue(
        targetMapping.windowsIdentity, &promotedAfter);
    Wh_Log(L"TRAYKEEPER_DIAG_INTERNAL_MOVE_END kind=restore identity=%llu key=\"%s\" verified=%d IsPromoted=%s%lu",
           static_cast<unsigned long long>(targetMapping.windowsIdentity),
           targetKey.c_str(), verified ? 1 : 0,
           hasPromotedAfter ? L"" : L"<missing>/",
           hasPromotedAfter ? promotedAfter : 0);

    if (
        verified
    ) {
        g_restoreMoveVerifiedCount.fetch_add(
            1,
            std::memory_order_relaxed
        );
    }

    Wh_Log(
        L"TRAYKEEPER_RESTORE_MOVE_COMPLETE "
        L"move=%llu "
        L"windowsIdentity=%llu "
        L"beforeTargetIndex=%u "
        L"requestedIndex=%u "
        L"afterValid=%d "
        L"afterTargetFound=%d "
        L"afterTargetIndex=%u "
        L"moveObserved=%d "
        L"precedingFoundAfter=%d "
        L"precedingIndexAfter=%u "
        L"followingFoundAfter=%d "
        L"followingIndexAfter=%u "
        L"relationRestored=%d "
        L"verified=%d",
        move,
        static_cast<unsigned long long>(
            targetMapping.windowsIdentity
        ),
        before.targetIndex,
        desiredIndex,
        after.valid
            ? 1
            : 0,
        after.targetFound
            ? 1
            : 0,
        after.targetIndex,
        moveObserved
            ? 1
            : 0,
        precedingFoundAfter
            ? 1
            : 0,
        precedingIndexAfter,
        followingFoundAfter
            ? 1
            : 0,
        followingIndexAfter,
        relationRestored
            ? 1
            : 0,
        verified
            ? 1
            : 0
    );
    return NewIconPlacementAttemptResult::Succeeded;
}

void __cdecl
NotificationAreaIconManager_AddVisible_Hook(
    void* pThis,
    void* iconImplementation
) {
    const unsigned long long callNumber =
        g_visibleAddCount.fetch_add(
            1,
            std::memory_order_relaxed
        ) +
        1;

    NotificationAreaIconManager_AddVisible_Original(
        pThis,
        iconImplementation
    );

    LiveIdentityMapping visibleMapping;
    const bool visibleMapped = LookupLiveMappingByImplementation(
        reinterpret_cast<std::uintptr_t>(iconImplementation),
        &visibleMapping);
    DWORD promoted = 0;
    const bool hasPromoted = visibleMapped && QueryPromotedValue(
        visibleMapping.windowsIdentity, &promoted);
    const std::wstring visibleKey = visibleMapped
        ? BuildLogicalKey(visibleMapping.windowsIdentity)
        : L"";
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_ADD event=%llu implementation=%p identity=%llu key=\"%s\" IsPromoted=%s%lu classification=visible-add-hook",
           callNumber, iconImplementation,
           static_cast<unsigned long long>(visibleMapped
               ? visibleMapping.windowsIdentity : 0),
           visibleKey.c_str(), hasPromoted ? L"" : L"<missing>/",
           hasPromoted ? promoted : 0);

    bool expectedIdentityReady = false;
    if (visibleMapped &&
        g_identityCaptureReadyLogged.compare_exchange_strong(
            expectedIdentityReady, true, std::memory_order_acq_rel)) {
        Wh_Log(L"TRAYKEEPER_DIAG_IDENTITY_CAPTURE_READY ready=1 stage=visible-add identity=%llu abi=%p source=%s",
               static_cast<unsigned long long>(visibleMapping.windowsIdentity),
               visibleMapping.resolvedIcon.get(),
               visibleMapping.abiHasReference
                   ? L"internal-query-interface"
                   : L"find-interface-no-refcount");
    }

    const bool internalMove =
        g_internalMoveDepth !=
        0;

    const bool taskbarMove =
        g_taskbarMoveDepth !=
        0;

    Wh_Log(
        L"TRAYKEEPER_VISIBLE_ADD "
        L"call=%llu "
        L"manager=%p "
        L"implementation=%p "
        L"internalMove=%d "
        L"taskbarMove=%d",
        callNumber,
        pThis,
        iconImplementation,
        internalMove
            ? 1
            : 0,
        taskbarMove
            ? 1
            : 0
    );

    if (
        taskbarMove
    ) {
        const unsigned long long suppressed =
            g_restoreSuppressedTaskbarMoveCount.fetch_add(
                1,
                std::memory_order_relaxed
            ) +
            1;

        Wh_Log(
            L"TRAYKEEPER_RESTORE_SUPPRESSED "
            L"suppressed=%llu "
            L"reason=\"taskbar-move-in-progress\" "
            L"manager=%p "
            L"implementation=%p",
            suppressed,
            pThis,
            iconImplementation
        );

        return;
    }

    RestoreCanonicalRelation(
        pThis,
        reinterpret_cast<std::uintptr_t>(iconImplementation),
        false,
        0
    );
    // The manager comes from this live taskbar callback, never from a saved
    // retry record. The retry reacquires the icon from the current overflow
    // vector before using it.
    ProcessPendingNewIconPlacements(pThis);
}
int __cdecl
TaskbarModel_GetOverflowIcons_Hook(
    void* pThis,
    void** result
) {
    g_overflowGetterCount.fetch_add(
        1,
        std::memory_order_relaxed
    );

    const int originalResult =
        TaskbarModel_GetOverflowIcons_Original(
            pThis,
            result
        );

    if (
        SUCCEEDED(
            static_cast<HRESULT>(
                originalResult
            )
        ) &&
        result &&
        *result
    ) {
        CacheTaskbarModel6(
            pThis
        );

        // Deferred placement retries run from AddVisible, which supplies the
        // current manager object as well as a taskbar-thread callback.
    }

    return originalResult;
}

int __cdecl
TaskbarModel_GetVisibleIcons_Hook(
    void* pThis,
    void** result
) {
    const int originalResult = TaskbarModel_GetVisibleIcons_Original(
        pThis, result);
    const unsigned long long callNumber =
        g_visibleCollectionGetterCount.fetch_add(
            1, std::memory_order_relaxed) + 1;

    // This getter is queried frequently by the taskbar. Only inspect a full
    // collection snapshot at most once every five seconds.
    const ULONGLONG now = GetTickCount64();
    ULONGLONG last = g_lastVisibleCollectionDiagnosticTick.load(
        std::memory_order_relaxed);
    if (last != 0 && now - last < 5000) {
        return originalResult;
    }
    if (!g_lastVisibleCollectionDiagnosticTick.compare_exchange_strong(
            last, now, std::memory_order_relaxed)) {
        return originalResult;
    }

    const unsigned long long captureSequence =
        g_diagnosticCaptureSequence.fetch_add(1, std::memory_order_relaxed) + 1;
    const ULONGLONG cycleStartTick = GetTickCount64();
    const ULONGLONG visibleStartTick = cycleStartTick;
    Wh_Log(L"TRAYKEEPER_DIAG_CAPTURE_CYCLE_BEGIN sequence=%llu consistency=sequential-non-atomic startTick=%llu threadId=%lu",
           captureSequence, static_cast<unsigned long long>(cycleStartTick),
           GetCurrentThreadId());
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_CAPTURE_BEGIN sequence=%llu startTick=%llu threadId=%lu",
           captureSequence, static_cast<unsigned long long>(visibleStartTick),
           GetCurrentThreadId());
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_COLLECTION_GET sequence=%llu call=%llu result=0x%08X collection=%p",
           captureSequence,
           callNumber, static_cast<unsigned int>(originalResult),
           result ? *result : nullptr);
    if (FAILED(static_cast<HRESULT>(originalResult)) || !result || !*result ||
        !g_notificationAreaIconVectorId) {
        Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_CAPTURE_END sequence=%llu status=failed reason=getter-or-vector-id-unavailable startTick=%llu endTick=%llu elapsedMs=%llu threadId=%lu",
               captureSequence, static_cast<unsigned long long>(visibleStartTick),
               static_cast<unsigned long long>(GetTickCount64()),
               static_cast<unsigned long long>(GetTickCount64() - visibleStartTick),
               GetCurrentThreadId());
        Wh_Log(L"TRAYKEEPER_DIAG_CAPTURE_CYCLE_END sequence=%llu consistency=sequential-non-atomic elapsedMs=%llu endTick=%llu threadId=%lu",
               captureSequence,
               static_cast<unsigned long long>(GetTickCount64() - cycleStartTick),
               static_cast<unsigned long long>(GetTickCount64()), GetCurrentThreadId());
        return originalResult;
    }

    void* vectorAbi = nullptr;
    const HRESULT query = reinterpret_cast<IUnknown*>(*result)->QueryInterface(
        *g_notificationAreaIconVectorId, &vectorAbi);
    if (FAILED(query) || !vectorAbi) {
        Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_COLLECTION_UNAVAILABLE sequence=%llu query=0x%08X",
               captureSequence,
               static_cast<unsigned int>(query));
        Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_CAPTURE_END sequence=%llu status=failed reason=vector-query-failed startTick=%llu endTick=%llu elapsedMs=%llu threadId=%lu",
               captureSequence, static_cast<unsigned long long>(visibleStartTick),
               static_cast<unsigned long long>(GetTickCount64()),
               static_cast<unsigned long long>(GetTickCount64() - visibleStartTick),
               GetCurrentThreadId());
        Wh_Log(L"TRAYKEEPER_DIAG_CAPTURE_CYCLE_END sequence=%llu consistency=sequential-non-atomic elapsedMs=%llu endTick=%llu threadId=%lu",
               captureSequence,
               static_cast<unsigned long long>(GetTickCount64() - cycleStartTick),
               static_cast<unsigned long long>(GetTickCount64()), GetCurrentThreadId());
        return originalResult;
    }

    const bool startupIdentityPending =
        !g_startupIdentityDiagnosticsLogged.load(std::memory_order_acquire);

    void** vtable = *reinterpret_cast<void***>(vectorAbi);
    Vector_GetAt_t getAt = nullptr;
    Vector_GetSize_t getSize = nullptr;
    unsigned int size = 0;
    HRESULT sizeResult = E_FAIL;
    unsigned int getAtFailures = 0;
    unsigned int failedIndices[8] = {};
    unsigned int loggedFailedIndices = 0;
    std::vector<LiveOverflowEntry> visibleDiagnosticEntries;
    if (vtable) {
        getAt = reinterpret_cast<Vector_GetAt_t>(vtable[6]);
        getSize = reinterpret_cast<Vector_GetSize_t>(vtable[7]);
        sizeResult = getSize ? getSize(vectorAbi, &size) : E_POINTER;
        Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_COLLECTION count=%u sizeResult=0x%08X",
               size, static_cast<unsigned int>(sizeResult));
        if (SUCCEEDED(sizeResult)) {
            if (startupIdentityPending) {
                visibleDiagnosticEntries.reserve(size);
            }
            for (unsigned int index = 0; index < size; index++) {
                void* itemAbi = nullptr;
                const HRESULT itemResult = getAt
                    ? getAt(vectorAbi, index, &itemAbi) : E_POINTER;
                LiveOverflowEntry diagnosticEntry;
                if (startupIdentityPending) {
                    diagnosticEntry.acquisitionResult = itemResult;
                }
                if (SUCCEEDED(itemResult) && itemAbi) {
                    if (startupIdentityPending) {
                        diagnosticEntry.acquired = true;
                        diagnosticEntry.itemAddress =
                            reinterpret_cast<std::uintptr_t>(itemAbi);
                    }
                    LiveIdentityMapping mapping;
                    const bool mapped = LookupLiveMapping(itemAbi, &mapping);
                    if (startupIdentityPending) {
                        diagnosticEntry.mapped = mapped;
                    }
                    const std::wstring logicalKey = mapped
                        ? BuildLogicalKey(mapping.windowsIdentity)
                        : std::wstring();
                    if (startupIdentityPending && mapped) {
                        diagnosticEntry.windowsIdentity = mapping.windowsIdentity;
                        diagnosticEntry.logicalKey = logicalKey;
                    }
                    DWORD promoted = 0;
                    const bool hasPromoted = mapped && LookupPromotedSnapshot(
                        mapping.windowsIdentity, &promoted);
                    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_ITEM sequence=%llu index=%u identity=%llu mapped=%d key=\"%s\" IsPromoted=%s%lu",
                           captureSequence, index, static_cast<unsigned long long>(mapped
                               ? mapping.windowsIdentity : 0), mapped ? 1 : 0,
                            logicalKey.c_str(),
                           hasPromoted ? L"" : L"<missing>/",
                           hasPromoted ? promoted : 0);
                    reinterpret_cast<IUnknown*>(itemAbi)->Release();
                } else {
                    if (loggedFailedIndices < ARRAYSIZE(failedIndices)) {
                        failedIndices[loggedFailedIndices++] = index;
                    }
                    getAtFailures++;
                }
                if (startupIdentityPending) {
                    visibleDiagnosticEntries.push_back(
                        std::move(diagnosticEntry));
                }
            }
        }
    }
    unsigned int afterSize = 0;
    const HRESULT afterSizeResult = getSize
        ? getSize(vectorAbi, &afterSize) : E_POINTER;
    const bool sizeChanged = SUCCEEDED(afterSizeResult) && afterSize != size;
    const wchar_t* visibleCaptureStatus = FAILED(sizeResult)
        ? L"failed"
        : (sizeChanged ? L"changed-during-capture"
                       : ((getAtFailures != 0 || FAILED(afterSizeResult))
                              ? L"partial" : L"complete"));
    Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_CAPTURE_END sequence=%llu status=%s beforeSize=%u afterSize=%u afterSizeResult=0x%08X getAtFailures=%u failedIndicesLogged=%u failedIndicesOmitted=%u startTick=%llu endTick=%llu elapsedMs=%llu threadId=%lu",
           captureSequence, visibleCaptureStatus,
           size, afterSize, static_cast<unsigned int>(afterSizeResult),
           getAtFailures, loggedFailedIndices,
           getAtFailures - loggedFailedIndices,
           static_cast<unsigned long long>(visibleStartTick),
           static_cast<unsigned long long>(GetTickCount64()),
           static_cast<unsigned long long>(GetTickCount64() - visibleStartTick),
           GetCurrentThreadId());
    for (unsigned int i = 0; i < loggedFailedIndices; ++i) {
        Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_GETAT_FAILURE sequence=%llu index=%u",
               captureSequence, failedIndices[i]);
    }
    reinterpret_cast<IUnknown*>(vectorAbi)->Release();
    const bool overflowModelAvailableForStartup =
        g_taskbarModel6.load(std::memory_order_acquire) != nullptr;
    const LiveOverflowSnapshot pairedOverflow =
        CaptureLiveOverflowSnapshot(nullptr, captureSequence);
    Wh_Log(L"TRAYKEEPER_DIAG_PAIRED_OVERFLOW sequence=%llu stage=after-visible status=%s reason=%s entries=%llu endTick=%llu threadId=%lu",
           captureSequence,
           pairedOverflow.valid ? pairedOverflow.diagnosticCaptureStatus : L"failed",
           pairedOverflow.valid ? L"none" : pairedOverflow.failureStage,
           static_cast<unsigned long long>(pairedOverflow.entries.size()),
           static_cast<unsigned long long>(GetTickCount64()), GetCurrentThreadId());
    if (startupIdentityPending && overflowModelAvailableForStartup) {
        std::vector<LiveOverflowEntry> allDiagnosticEntries =
            visibleDiagnosticEntries;
        allDiagnosticEntries.insert(allDiagnosticEntries.end(),
                                    pairedOverflow.entries.begin(),
                                    pairedOverflow.entries.end());
        const wchar_t* overflowStatus = pairedOverflow.valid
            ? pairedOverflow.diagnosticCaptureStatus
            : L"failed";
        Wh_Log(L"TRAYKEEPER_DIAG_STARTUP_IDENTITY_CAPTURE_BEGIN "
               L"sequence=%llu visibleStatus=%s overflowStatus=%s "
               L"overflowFailure=%s consistency=sequential-non-atomic",
               captureSequence, visibleCaptureStatus, overflowStatus,
               pairedOverflow.valid ? L"none" : pairedOverflow.failureStage);
        LogStartupIdentityCollectionDiagnostics(
            L"visible", visibleDiagnosticEntries, size,
            visibleCaptureStatus, allDiagnosticEntries, false);
        LogStartupIdentityCollectionDiagnostics(
            L"overflow", pairedOverflow.entries, pairedOverflow.size,
            overflowStatus, allDiagnosticEntries, true);
        Wh_Log(L"TRAYKEEPER_DIAG_STARTUP_IDENTITY_CAPTURE_END sequence=%llu "
               L"combinedEntries=%llu",
               captureSequence,
               static_cast<unsigned long long>(allDiagnosticEntries.size()));
        TrySettleStartupIdentityCapture(
            captureSequence, visibleCaptureStatus, size,
            visibleDiagnosticEntries, pairedOverflow);
    }
    const ULONGLONG uiOrderStartTick = GetTickCount64();
    Wh_Log(L"TRAYKEEPER_DIAG_PAIRED_UIORDER_BEGIN sequence=%llu stage=after-overflow startTick=%llu threadId=%lu",
           captureSequence, static_cast<unsigned long long>(uiOrderStartTick),
           GetCurrentThreadId());
    const UIOrderSnapshot pairedOrder = CaptureUIOrderSnapshot();
    const std::vector<LogicalSnapshotEntry> pairedLogical =
        BuildLogicalSnapshot(pairedOrder);
    Wh_Log(L"TRAYKEEPER_DIAG_PAIRED_UIORDER_END sequence=%llu status=%s statusCode=%ld entries=%llu startTick=%llu endTick=%llu elapsedMs=%llu threadId=%lu",
           captureSequence,
           pairedOrder.valid ? L"complete" : L"failed", pairedOrder.status,
           static_cast<unsigned long long>(pairedOrder.entries.size()),
           static_cast<unsigned long long>(uiOrderStartTick),
           static_cast<unsigned long long>(GetTickCount64()),
           static_cast<unsigned long long>(GetTickCount64() - uiOrderStartTick),
           GetCurrentThreadId());
    for (std::size_t index = 0; index < pairedLogical.size(); ++index) {
        const LogicalSnapshotEntry& entry = pairedLogical[index];
        Wh_Log(L"TRAYKEEPER_DIAG_PAIRED_UIORDER_ITEM sequence=%llu index=%llu identity=%llu mapped=%d unique=%d key=\"%s\"",
               captureSequence, static_cast<unsigned long long>(index),
               static_cast<unsigned long long>(entry.identity),
               entry.key.empty() ? 0 : 1, entry.unique ? 1 : 0,
               entry.key.c_str());
    }
    Wh_Log(L"TRAYKEEPER_DIAG_CAPTURE_CYCLE_END sequence=%llu consistency=sequential-non-atomic elapsedMs=%llu endTick=%llu threadId=%lu",
           captureSequence,
           static_cast<unsigned long long>(GetTickCount64() - cycleStartTick),
           static_cast<unsigned long long>(GetTickCount64()), GetCurrentThreadId());
    return originalResult;
}
void __cdecl
NotificationAreaIcon2_Constructor_Hook(
    void* pThis,
    void* identityRvalueReference,
    void* settingsPairReference
) {
    const unsigned long long callNumber =
        g_liveConstructorCount.fetch_add(
            1,
            std::memory_order_relaxed
        ) +
        1;

    std::uint64_t windowsIdentity =
        0;

    if (
        settingsPairReference
    ) {
        std::memcpy(
            &windowsIdentity,
            settingsPairReference,
            sizeof(
                windowsIdentity
            )
        );
    }

    NotificationAreaIcon2_Constructor_Original(
        pThis,
        identityRvalueReference,
        settingsPairReference
    );

    void* queriedAbi =
        nullptr;

    HRESULT queryResult = E_NOINTERFACE;
    bool queriedAbiHasReference = false;
    const wchar_t* queryInterfaceSource = L"unavailable";

    if (g_notificationAreaIconInterfaceId) {
        if (NotificationAreaIcon_QueryInterface) {
            queryInterfaceSource = L"internal-symbol";
            queryResult = static_cast<HRESULT>(
                NotificationAreaIcon_QueryInterface(
                    pThis,
                    *g_notificationAreaIconInterfaceId,
                    &queriedAbi));
            queriedAbiHasReference = SUCCEEDED(queryResult) && queriedAbi;
        } else if (NotificationAreaIcon_FindInterface) {
            queryInterfaceSource = L"find-interface-no-refcount";
            queriedAbi = NotificationAreaIcon_FindInterface(
                pThis, *g_notificationAreaIconInterfaceId);
            queryResult = queriedAbi ? S_OK : E_NOINTERFACE;
        }
    }

    // Keep ownership only when the query path explicitly returned an owned
    // COM reference. FindInterface is borrowed and is never released here.
    ComPtr<IUnknown> queriedAbiOwner;
    if (queriedAbi && queriedAbiHasReference) {
        queriedAbiOwner.attach(reinterpret_cast<IUnknown*>(queriedAbi));
    }

    const UIOrderSnapshot current =
        CaptureUIOrderSnapshot();

    const unsigned int identityOccurrences =
        CountIdentity(
            current,
            windowsIdentity
        );

    const std::wstring logicalKey =
        windowsIdentity !=
                0
            ? BuildLogicalKey(
                  windowsIdentity
              )
            : L"";

    if (kIdentityV1DiagnosticsEnabled && windowsIdentity != 0) {
        QueueIdentityV1Diagnostic(windowsIdentity);
    }

    DWORD promoted = 0;
    const bool hasPromoted = windowsIdentity != 0 &&
        QueryPromotedValue(windowsIdentity, &promoted);

    Wh_Log(
        L"TRAYKEEPER_DIAG_ICON_CREATED_OR_RECREATED "
        L"call=%llu "
        L"implementation=%p "
        L"abi=%p "
        L"windowsIdentity=%llu "
        L"logicalKey=\"%s\" "
        L"IsPromoted=%s%lu "
        L"queryResult=0x%08X "
        L"queryInterfaceSource=%s "
        L"abiHasReference=%d "
        L"uiOrderOccurrences=%u "
        L"logicalSupported=%d",
        callNumber,
        pThis,
        queriedAbi,
        static_cast<unsigned long long>(
            windowsIdentity
        ),
        logicalKey.c_str(),
        hasPromoted ? L"" : L"<missing>/",
        hasPromoted ? promoted : 0,
        static_cast<unsigned int>(
            queryResult
        ),
        queryInterfaceSource,
        queriedAbiHasReference ? 1 : 0,
        identityOccurrences,
        logicalKey.empty()
            ? 0
            : 1
    );

    if (
        SUCCEEDED(
            queryResult
        ) &&
        queriedAbi &&
        windowsIdentity !=
            0
    ) {
        LiveIdentityMapping mapping;

        mapping.implementationAddress = reinterpret_cast<std::uintptr_t>(pThis);
        mapping.abiAddress = reinterpret_cast<std::uintptr_t>(queriedAbi);

        mapping.windowsIdentity =
            windowsIdentity;

        mapping.abiHasReference =
            queriedAbiHasReference;

        IWeakReferenceSource* weakSourceRaw = nullptr;
        const HRESULT weakSourceQueryResult =
            reinterpret_cast<IUnknown*>(queriedAbi)->QueryInterface(
                __uuidof(IWeakReferenceSource),
                reinterpret_cast<void**>(&weakSourceRaw));
        ComPtr<IWeakReferenceSource> weakSource(
            weakSourceRaw, kAdoptComReference);

        IWeakReference* weakReferenceRaw = nullptr;
        const HRESULT getWeakReferenceResult =
            SUCCEEDED(weakSourceQueryResult) && weakSource
                ? weakSource.get()->GetWeakReference(&weakReferenceRaw)
                : weakSourceQueryResult;
        ComPtr<IWeakReference> weakReference(
            weakReferenceRaw, kAdoptComReference);

        IAgileObject* weakAgileObjectRaw = nullptr;
        const HRESULT weakReferenceAgileQueryResult =
            SUCCEEDED(getWeakReferenceResult) && weakReference
                ? weakReference.get()->QueryInterface(
                      __uuidof(IAgileObject),
                      reinterpret_cast<void**>(&weakAgileObjectRaw))
                : getWeakReferenceResult;
        ComPtr<IAgileObject> weakAgileObject(
            weakAgileObjectRaw, kAdoptComReference);

        if (mapping.abiAddress && weakReference &&
            SUCCEEDED(weakReferenceAgileQueryResult) && weakAgileObject) {
            mapping.weakReference =
                std::make_shared<ComPtr<IWeakReference>>(
                    std::move(weakReference));
            const std::uint64_t instanceToken = StoreLiveMapping(mapping);
            if (instanceToken) {
                const unsigned long long mapped =
                    g_liveMappingCount.fetch_add(
                        1,
                        std::memory_order_relaxed) + 1;

                Wh_Log(
                    L"TRAYKEEPER_LIVE_IDENTITY_MAP "
                    L"mapped=%llu "
                    L"instanceToken=%llu "
                    L"implementation=%p "
                    L"abi=%p "
                    L"windowsIdentity=%llu "
                    L"source=%s "
                    L"abiHasReference=%d "
                    L"uiOrderOccurrences=%u "
                    L"logicalSupported=%d",
                    mapped,
                    static_cast<unsigned long long>(instanceToken),
                    pThis,
                    queriedAbi,
                    static_cast<unsigned long long>(windowsIdentity),
                    queryInterfaceSource,
                    queriedAbiHasReference ? 1 : 0,
                    identityOccurrences,
                    logicalKey.empty() ? 0 : 1);
            }
        } else {
            Wh_Log(
                L"TRAYKEEPER_LIVE_IDENTITY_MAP_SKIPPED "
                L"implementation=%p windowsIdentity=%llu "
                L"abiAddress=%p sourceQI=0x%08X getWeak=0x%08X "
                L"weakAgileQI=0x%08X weakAgilePtr=%d",
                pThis,
                static_cast<unsigned long long>(windowsIdentity),
                reinterpret_cast<void*>(mapping.abiAddress),
                static_cast<unsigned int>(weakSourceQueryResult),
                static_cast<unsigned int>(getWeakReferenceResult),
                static_cast<unsigned int>(weakReferenceAgileQueryResult),
                weakAgileObject ? 1 : 0);
        }
    }
}

OrderingBehavior GetOrderingBehavior() {
    return
        static_cast<OrderingBehavior>(
            g_traykeeperOrderingBehavior.load(
                std::memory_order_acquire
            )
        );
}

void LoadSettings() {
    PCWSTR orderingSetting =
        Wh_GetStringSetting(
            L"traykeeperOrderingBehavior"
        );

    OrderingBehavior behavior =
        OrderingBehavior::LockAll;

    if (
        orderingSetting &&
        _wcsicmp(
            orderingSetting,
            L"preserveManual"
        ) ==
            0
    ) {
        behavior =
            OrderingBehavior::PreserveManual;
    }

    Wh_FreeStringSetting(
        orderingSetting
    );

    PCWSTR newIconSetting =
        Wh_GetStringSetting(
            L"traykeeperNewIconBehavior"
        );

    NewIconBehavior traykeeperNewIconBehavior =
        NewIconBehavior::WindowsDefault;

    if (
        newIconSetting &&
        _wcsicmp(
            newIconSetting,
            L"placeAtEnd"
        ) ==
            0
    ) {
        traykeeperNewIconBehavior =
            NewIconBehavior::PlaceAtEnd;
    }

    Wh_FreeStringSetting(
        newIconSetting
    );

    g_traykeeperOrderingBehavior.store(
        static_cast<int>(
            behavior
        ),
        std::memory_order_release
    );

    g_traykeeperNewIconBehavior.store(
        static_cast<int>(
            traykeeperNewIconBehavior
        ),
        std::memory_order_release
    );

    Wh_Log(
        L"TRAYKEEPER_SETTINGS "
        L"traykeeperOrderingBehavior=%s "
        L"traykeeperNewIconBehavior=%s",
        behavior ==
                OrderingBehavior::PreserveManual
            ? L"preserveManual"
            : L"lockAll",
        traykeeperNewIconBehavior ==
                NewIconBehavior::PlaceAtEnd
            ? L"placeAtEnd"
            : L"windowsDefault"
    );
}
int __cdecl
TaskbarModel_MoveNotificationAreaIcon_Hook(
    void* pThis,
    void* notificationAreaIconAbi,
    int location,
    unsigned int index
) {
    if (
        g_internalMoveDepth !=
        0
    ) {
        LiveIdentityMapping internalMapping;
        const bool internalMapped = LookupLiveMapping(
            notificationAreaIconAbi, &internalMapping);
        DWORD internalPromoted = 0;
        const bool hasInternalPromoted = internalMapped &&
            QueryPromotedValue(internalMapping.windowsIdentity,
                               &internalPromoted);
        MarkInternalMoveWindow(internalMapped
            ? internalMapping.windowsIdentity : 0);
    Wh_Log(L"TRAYKEEPER_DIAG_MOVE_REQUEST origin=TrayKeeper-internal identity=%llu key=\"%s\" location=%d destination=%s requestedIndex=%u IsPromotedBefore=%s%lu",
               static_cast<unsigned long long>(internalMapped
                   ? internalMapping.windowsIdentity : 0),
               internalMapped ? BuildLogicalKey(
                   internalMapping.windowsIdentity).c_str() : L"",
               location, location == kOverflowLocation ? L"overflow" : L"visible-or-other", index,
               hasInternalPromoted ? L"" : L"<missing>/",
               hasInternalPromoted ? internalPromoted : 0);
        const unsigned long long forwarded =
            g_internalForwardedMoveCount.fetch_add(
                1,
                std::memory_order_relaxed
            ) +
            1;

        Wh_Log(
            L"TRAYKEEPER_INTERNAL_TASKBAR_MOVE_FORWARDED "
            L"move=%llu "
            L"iconAbi=%p "
            L"location=%d "
            L"index=%u",
            forwarded,
            notificationAreaIconAbi,
            location,
            index
        );

        const int internalResult =
            TaskbarModel_MoveNotificationAreaIcon_Original(
                pThis,
                notificationAreaIconAbi,
                location,
                index
            );
        DWORD promotedAfter = 0;
        const bool hasPromotedAfter = internalMapped &&
            QueryPromotedValue(internalMapping.windowsIdentity,
                               &promotedAfter);
        Wh_Log(L"TRAYKEEPER_DIAG_MOVE_COMPLETE origin=TrayKeeper-internal identity=%llu result=0x%08X IsPromotedAfter=%s%lu",
               static_cast<unsigned long long>(internalMapped
                   ? internalMapping.windowsIdentity : 0),
               static_cast<unsigned int>(internalResult),
               hasPromotedAfter ? L"" : L"<missing>/",
               hasPromotedAfter ? promotedAfter : 0);
        return internalResult;
    }

    if (
        GetOrderingBehavior() ==
        OrderingBehavior::LockAll
    ) {
        const unsigned long long moveNumber =
            g_blockedMoveCount.fetch_add(
                1,
                std::memory_order_relaxed
            ) +
            1;

        Wh_Log(
            L"TRAYKEEPER_MOVE_BLOCKED "
            L"move=%llu "
            L"iconAbi=%p "
            L"location=%d "
            L"index=%u",
            moveNumber,
            notificationAreaIconAbi,
            location,
            index
        );

        return
            static_cast<int>(
                S_OK
            );
    }

    LiveIdentityMapping liveMapping;

    const bool liveMapped =
        LookupLiveMapping(
            notificationAreaIconAbi,
            &liveMapping
        );

    if (liveMapped) {
        CancelPendingNewIconPlacementForExternalMove(
            liveMapping.windowsIdentity,
            BuildLogicalKey(liveMapping.windowsIdentity));
    }

    DWORD promotedBefore = 0;
    const bool hasPromotedBefore = liveMapped && QueryPromotedValue(
        liveMapping.windowsIdentity, &promotedBefore);
    MarkInternalMoveWindow(0);
    Wh_Log(L"TRAYKEEPER_DIAG_MOVE_REQUEST origin=user-or-external identity=%llu key=\"%s\" location=%d destination=%s requestedIndex=%u IsPromotedBefore=%s%lu",
           static_cast<unsigned long long>(liveMapped
               ? liveMapping.windowsIdentity : 0),
           liveMapped ? BuildLogicalKey(
               liveMapping.windowsIdentity).c_str() : L"",
           location, location == kOverflowLocation ? L"overflow" : L"visible-or-other", index,
           hasPromotedBefore ? L"" : L"<missing>/",
           hasPromotedBefore ? promotedBefore : 0);

    const UIOrderSnapshot before =
        CaptureUIOrderSnapshot();
    const LiveOverflowSnapshot overflowBefore = liveMapped
        ? CaptureLiveOverflowSnapshot(notificationAreaIconAbi)
        : LiveOverflowSnapshot{};
    Wh_Log(L"TRAYKEEPER_DIAG_MOVE_COLLECTIONS phase=before identity=%llu targetInOverflow=%d overflowIndex=%u overflowCount=%u snapshotValid=%d",
           static_cast<unsigned long long>(liveMapped
               ? liveMapping.windowsIdentity : 0),
           overflowBefore.targetFound ? 1 : 0,
           overflowBefore.targetIndex, overflowBefore.size,
           overflowBefore.valid ? 1 : 0);
    Wh_Log(L"TRAYKEEPER_DIAG_UIORDER phase=move-before valid=%d count=%llu",
           before.valid ? 1 : 0,
           static_cast<unsigned long long>(before.entries.size()));
    for (std::size_t entry = 0; entry < before.entries.size(); entry++) {
        Wh_Log(L"TRAYKEEPER_DIAG_UIORDER_ITEM phase=move-before index=%llu identity=%llu key=\"%s\"",
               static_cast<unsigned long long>(entry),
               static_cast<unsigned long long>(before.entries[entry]),
               BuildLogicalKey(before.entries[entry]).c_str());
    }

    const unsigned int liveIdentityOccurrencesBefore =
        liveMapped
            ? CountIdentity(
                  before,
                  liveMapping.windowsIdentity
              )
            : 0;

    const unsigned long long moveNumber =
        g_allowedMoveCount.fetch_add(
            1,
            std::memory_order_relaxed
        ) +
        1;

    Wh_Log(
        L"TRAYKEEPER_MOVE_ALLOWED "
        L"move=%llu "
        L"iconAbi=%p "
        L"liveMapped=%d "
        L"liveWindowsIdentity=%llu "
        L"liveIdentityOccurrencesBefore=%u "
        L"location=%d "
        L"index=%u "
        L"beforeValid=%d "
        L"beforeEntries=%llu",
        moveNumber,
        notificationAreaIconAbi,
        liveMapped
            ? 1
            : 0,
        static_cast<unsigned long long>(
            liveMapped
                ? liveMapping.windowsIdentity
                : 0
        ),
        liveIdentityOccurrencesBefore,
        location,
        index,
        before.valid
            ? 1
            : 0,
        static_cast<unsigned long long>(
            before.entries.size()
        )
    );

    g_taskbarMoveDepth++;

    const int result =
        TaskbarModel_MoveNotificationAreaIcon_Original(
            pThis,
            notificationAreaIconAbi,
            location,
            index
        );

    g_taskbarMoveDepth--;

    const UIOrderSnapshot after =
        CaptureUIOrderSnapshot();
    Wh_Log(L"TRAYKEEPER_DIAG_UIORDER phase=move-after valid=%d count=%llu",
           after.valid ? 1 : 0,
           static_cast<unsigned long long>(after.entries.size()));
    for (std::size_t entry = 0; entry < after.entries.size(); entry++) {
        Wh_Log(L"TRAYKEEPER_DIAG_UIORDER_ITEM phase=move-after index=%llu identity=%llu key=\"%s\"",
               static_cast<unsigned long long>(entry),
               static_cast<unsigned long long>(after.entries[entry]),
               BuildLogicalKey(after.entries[entry]).c_str());
    }

    DWORD promotedAfter = 0;
    const bool hasPromotedAfter = liveMapped && QueryPromotedValue(
        liveMapping.windowsIdentity, &promotedAfter);
    const LiveOverflowSnapshot overflowAfter = liveMapped
        ? CaptureLiveOverflowSnapshot(notificationAreaIconAbi)
        : LiveOverflowSnapshot{};
    Wh_Log(L"TRAYKEEPER_DIAG_MOVE_COMPLETE origin=user-or-external identity=%llu key=\"%s\" location=%d requestedIndex=%u result=0x%08X IsPromotedBefore=%s%lu IsPromotedAfter=%s%lu targetInOverflowAfter=%d overflowIndexAfter=%u",
           static_cast<unsigned long long>(liveMapped
               ? liveMapping.windowsIdentity : 0),
           liveMapped ? BuildLogicalKey(
               liveMapping.windowsIdentity).c_str() : L"",
           location, index, static_cast<unsigned int>(result),
           hasPromotedBefore ? L"" : L"<missing>/",
           hasPromotedBefore ? promotedBefore : 0,
           hasPromotedAfter ? L"" : L"<missing>/",
           hasPromotedAfter ? promotedAfter : 0,
           overflowAfter.targetFound ? 1 : 0,
           overflowAfter.targetIndex);
    Wh_Log(L"TRAYKEEPER_DIAG_MOVE_COLLECTIONS phase=after identity=%llu targetFound=%d overflowCount=%u targetIndex=%u snapshotValid=%d",
           static_cast<unsigned long long>(liveMapped
               ? liveMapping.windowsIdentity : 0),
           overflowAfter.targetFound ? 1 : 0,
           overflowAfter.size,
           overflowAfter.targetIndex,
           overflowAfter.valid ? 1 : 0);

    const bool orderChanged =
        before.valid &&
        after.valid &&
        before.entries !=
            after.entries;

    Wh_Log(
        L"TRAYKEEPER_MOVE_ALLOWED_COMPLETE "
        L"move=%llu "
        L"result=0x%08X "
        L"afterValid=%d "
        L"afterEntries=%llu "
        L"orderChanged=%d",
        moveNumber,
        static_cast<unsigned int>(
            result
        ),
        after.valid
            ? 1
            : 0,
        static_cast<unsigned long long>(
            after.entries.size()
        ),
        orderChanged
            ? 1
            : 0
    );

    if (
        !SUCCEEDED(
            static_cast<HRESULT>(
                result
            )
        ) ||
        !orderChanged
    ) {
        return result;
    }

    std::uint64_t movedIdentity =
        0;

    const wchar_t* identitySource =
        L"unresolved";

    if (
        liveMapped &&
        liveMapping.windowsIdentity !=
            0 &&
        CountIdentity(
            after,
            liveMapping.windowsIdentity
        ) ==
            1
    ) {
        movedIdentity =
            liveMapping.windowsIdentity;

        identitySource =
            L"live-map";

        g_liveMappedMoveCount.fetch_add(
            1,
            std::memory_order_relaxed
        );
    } else {
        movedIdentity =
            FindSingleMovedIdentity(
                before,
                after
            );

        if (
            movedIdentity !=
            0
        ) {
            identitySource =
                L"registry-diff";

            g_registryFallbackMoveCount.fetch_add(
                1,
                std::memory_order_relaxed
            );
        }
    }

    Wh_Log(
        L"TRAYKEEPER_MANUAL_IDENTITY "
        L"move=%llu "
        L"identity=%llu "
        L"source=%s "
        L"liveMapped=%d "
        L"liveWindowsIdentity=%llu",
        moveNumber,
        static_cast<unsigned long long>(
            movedIdentity
        ),
        identitySource,
        liveMapped
            ? 1
            : 0,
        static_cast<unsigned long long>(
            liveMapped
                ? liveMapping.windowsIdentity
                : 0
        )
    );

    LearnManualMove(
        after,
        movedIdentity,
        identitySource,
        location,
        index
    );

    return result;
}

bool IsNotificationAreaIconConstructorSymbol(
    const wchar_t* symbol
) {
    return
        symbol &&
        ContainsText(
            symbol,
            L"public: __cdecl "
        ) &&
        ContainsText(
            symbol,
            L"NotificationAreaIcon2::NotificationAreaIcon2("
        ) &&
        ContainsText(
            symbol,
            L"NotificationAreaIconIdentity &&"
        ) &&
        ContainsText(
            symbol,
            L"pair<unsigned __int64"
        ) &&
        ContainsText(
            symbol,
            L"HKEY__"
        );
}

bool IsNotificationAreaIconQueryInterfaceSymbol(
    const wchar_t* symbol
) {
    return
        ContainsText(
            symbol,
            L"root_implements<"
        ) &&
        ContainsText(
            symbol,
            L"NotificationAreaIcon2"
        ) &&
        ContainsText(
            symbol,
            L">::query_interface("
        ) &&
        ContainsText(
            symbol,
            L"winrt::guid const &"
        ) &&
        ContainsText(
            symbol,
            L"void * *"
        ) &&
        !ContainsText(
            symbol,
            L"query_interface_common"
        ) &&
        !ContainsText(
            symbol,
            L"query_interface_tearoff"
        );
}

bool IsNotificationAreaIconFindInterfaceSymbol(
    const wchar_t* symbol
) {
    return ContainsText(symbol, L"public: virtual void * ") &&
           ContainsText(symbol, L"winrt::implements<") &&
           ContainsText(symbol,
                        L"implementation::NotificationAreaIcon2,") &&
           ContainsText(symbol,
                        L">::find_interface(struct winrt::guid const &)const");
}

bool IsNotificationAreaIconIidSymbol(
    const wchar_t* symbol
) {
    constexpr wchar_t expected[] =
        L"struct guid::guid const "
        L"winrt::impl::guid_v<struct "
        L"winrt::WindowsUdk::UI::Shell::"
        L"INotificationAreaIcon>";

    return
        symbol &&
        std::wcscmp(
            symbol,
            expected
        ) ==
            0;
}

bool IsNotificationAreaIconVectorIidSymbol(
    const wchar_t* symbol
) {
    constexpr wchar_t expected[] =
        L"struct guid::guid const "
        L"winrt::impl::guid_v<struct "
        L"winrt::Windows::Foundation::Collections::"
        L"IVector<struct "
        L"winrt::WindowsUdk::UI::Shell::"
        L"NotificationAreaIcon> >";

    return
        symbol &&
        std::wcscmp(
            symbol,
            expected
        ) ==
            0;
}

bool IsTaskbarModel3IidSymbol(const wchar_t* symbol) {
    constexpr wchar_t expected[] =
        L"struct guid::guid const "
        L"winrt::impl::guid_v<struct "
        L"winrt::WindowsUdk::UI::Shell::ITaskbarModel3>";
    return symbol && std::wcscmp(symbol, expected) == 0;
}

bool IsTaskbarModel5IidSymbol(const wchar_t* symbol) {
    constexpr wchar_t expected[] =
        L"struct guid::guid const "
        L"winrt::impl::guid_v<struct "
        L"winrt::WindowsUdk::UI::Shell::ITaskbarModel5>";
    return symbol && std::wcscmp(symbol, expected) == 0;
}

bool IsNotificationAreaIconManagerMoveIconSymbol(
    const wchar_t* symbol
) {
    constexpr wchar_t expected[] =
        L"public: void __cdecl "
        L"NotificationAreaIconManager2::MoveIcon("
        L"struct winrt::WindowsUdk::UI::Shell::"
        L"NotificationAreaIcon,"
        L"enum winrt::WindowsUdk::UI::Shell::"
        L"NotificationAreaIconLocation,"
        L"unsigned int)";

    return
        symbol &&
        std::wcscmp(
            symbol,
            expected
        ) ==
            0;
}

bool IsVisibleIconsGetterSymbol(const wchar_t* symbol) {
    return symbol &&
           ContainsText(symbol, L"get_NotificationArea") &&
           ContainsText(symbol, L"Icons(void * *)") &&
           !ContainsText(symbol, L"Overflow");
}

bool ResolveLiveIdentitySymbols(
    HMODULE taskbarModule
) {
    NotificationAreaIcon2_Constructor_Target =
        nullptr;

    NotificationAreaIcon_QueryInterface =
        nullptr;

    NotificationAreaIcon_FindInterface =
        nullptr;

    NotificationAreaIconManager_MoveIcon =
        nullptr;

    g_notificationAreaIconInterfaceId =
        nullptr;

    g_taskbarModel3InterfaceId =
        nullptr;

    g_taskbarModel5InterfaceId = nullptr;

    g_notificationAreaIconVectorId =
        nullptr;

    WH_FIND_SYMBOL_OPTIONS options{};

    options.optionsSize =
        sizeof(
            options
        );

    options.symbolServer =
        nullptr;

    options.noUndecoratedSymbols =
        FALSE;

    WH_FIND_SYMBOL symbol{};

    HANDLE search =
        Wh_FindFirstSymbol(
            taskbarModule,
            &options,
            &symbol
        );

    if (
        !search
    ) {
        Wh_Log(
            L"TRAYKEEPER_LIVE_IDENTITY_SYMBOL_ENUMERATION_FAILED "
            L"lastError=%lu",
            GetLastError()
        );

        return false;
    }

    unsigned int constructorMatches =
        0;

    unsigned int queryInterfaceMatches =
        0;

    unsigned int findInterfaceMatches =
        0;

    unsigned int queryInterfaceCandidateMatches =
        0;

    unsigned int iidMatches =
        0;

    unsigned int vectorIidMatches =
        0;
    unsigned int taskbarModel3IidMatches =
        0;

    unsigned int managerMoveMatches =
        0;
    unsigned int visibleGetterMatches =
        0;
    std::vector<std::wstring> managerLifecycleSymbols;
    std::vector<std::wstring> managerContextSymbols;
    std::vector<std::wstring> iconLifecycleSymbols;
    std::vector<std::wstring> collectionChangeSymbols;

    do {
        if (symbol.symbol) {
            const bool concreteManagerMethod =
                ContainsText(symbol.symbol, L"NotificationAreaIconManager2::") &&
                !ContainsText(symbol.symbol, L"winrt::impl::") &&
                !ContainsText(symbol.symbol, L"produce_base<") &&
                !ContainsText(symbol.symbol, L"produce<");
            const bool concreteIconMethod =
                ContainsText(symbol.symbol, L"NotificationAreaIcon2::") &&
                !ContainsText(symbol.symbol, L"winrt::impl::") &&
                !ContainsText(symbol.symbol, L"produce_base<") &&
                !ContainsText(symbol.symbol, L"produce<");
            const bool managerLifecycleName =
                ContainsText(symbol.symbol, L"Add") ||
                ContainsText(symbol.symbol, L"Create") ||
                ContainsText(symbol.symbol, L"Insert") ||
                ContainsText(symbol.symbol, L"Remove") ||
                ContainsText(symbol.symbol, L"Delete") ||
                ContainsText(symbol.symbol, L"Destroy");
            const bool iconLifecycleName =
                ContainsText(symbol.symbol, L"NotificationAreaIcon2::NotificationAreaIcon2") ||
                ContainsText(symbol.symbol, L"~NotificationAreaIcon2") ||
                ContainsText(symbol.symbol, L"Add") ||
                ContainsText(symbol.symbol, L"Create") ||
                ContainsText(symbol.symbol, L"Insert") ||
                ContainsText(symbol.symbol, L"Remove") ||
                ContainsText(symbol.symbol, L"Delete") ||
                ContainsText(symbol.symbol, L"Destroy") ||
                ContainsText(symbol.symbol, L"Close") ||
                ContainsText(symbol.symbol, L"Release");
            const bool collectionChangeName =
                ContainsText(symbol.symbol, L"NotificationAreaIcon") &&
                (ContainsText(symbol.symbol, L"CollectionChanged") ||
                 ContainsText(symbol.symbol, L"VectorChanged") ||
                 ContainsText(symbol.symbol, L"Changed"));
            const bool concreteCollectionEventMethod =
                !ContainsText(symbol.symbol, L"winrt::impl::") &&
                !ContainsText(symbol.symbol, L"produce_base<") &&
                !ContainsText(symbol.symbol, L"produce<") &&
                (concreteManagerMethod || concreteIconMethod ||
                 ContainsText(symbol.symbol, L"TaskbarModel::") ||
                 ContainsText(symbol.symbol,
                    L"NotificationAreaIconCollectionChangedEventArgs::"));

            if (concreteManagerMethod && managerLifecycleName) {
                managerLifecycleSymbols.emplace_back(symbol.symbol);
            } else if (concreteManagerMethod &&
                       (ContainsText(symbol.symbol, L"ShellNotifyIcon") ||
                        ContainsText(symbol.symbol, L"VisiblePromotedIcons") ||
                        ContainsText(symbol.symbol, L"VisibleOverflowIcons"))) {
                managerContextSymbols.emplace_back(symbol.symbol);
            } else if (concreteIconMethod && iconLifecycleName) {
                iconLifecycleSymbols.emplace_back(symbol.symbol);
            }
            if (collectionChangeName && concreteCollectionEventMethod) {
                collectionChangeSymbols.emplace_back(symbol.symbol);
            }
        }

        if (symbol.symbol &&
            ContainsText(symbol.symbol, L"NotificationAreaIcon") &&
            (ContainsText(symbol.symbol, L"query_interface") ||
             ContainsText(symbol.symbol, L"QueryInterface"))) {
            queryInterfaceCandidateMatches++;
            if (queryInterfaceCandidateMatches <= 32) {
                Wh_Log(
                    L"TRAYKEEPER_LIVE_IDENTITY_QUERY_CANDIDATE "
                    L"candidate=%u address=%p symbol=\"%s\"",
                    queryInterfaceCandidateMatches,
                    symbol.address,
                    symbol.symbol
                );
            }
        }

        if (
            IsNotificationAreaIconConstructorSymbol(
                symbol.symbol
            )
        ) {
            constructorMatches++;

            if (
                !NotificationAreaIcon2_Constructor_Target
            ) {
                NotificationAreaIcon2_Constructor_Target =
                    reinterpret_cast<
                        NotificationAreaIcon2_Constructor_t
                    >(
                        symbol.address
                    );
            }
        }

        if (
            IsNotificationAreaIconQueryInterfaceSymbol(
                symbol.symbol
            )
        ) {
            queryInterfaceMatches++;

            if (
                !NotificationAreaIcon_QueryInterface
            ) {
                NotificationAreaIcon_QueryInterface =
                    reinterpret_cast<
                        NotificationAreaIcon_QueryInterface_t
                    >(
                        symbol.address
                    );
            }
        }

        if (IsNotificationAreaIconFindInterfaceSymbol(symbol.symbol)) {
            findInterfaceMatches++;
            if (!NotificationAreaIcon_FindInterface) {
                NotificationAreaIcon_FindInterface =
                    reinterpret_cast<NotificationAreaIcon_FindInterface_t>(
                        symbol.address);
            }
        }

        if (
            IsNotificationAreaIconIidSymbol(
                symbol.symbol
            )
        ) {
            iidMatches++;

            if (
                !g_notificationAreaIconInterfaceId
            ) {
                g_notificationAreaIconInterfaceId =
                    reinterpret_cast<
                        const GUID*
                    >(
                        symbol.address
                    );
            }
        }

        if (
            IsNotificationAreaIconVectorIidSymbol(
                symbol.symbol
            )
        ) {
            vectorIidMatches++;

            if (
                !g_notificationAreaIconVectorId
            ) {
                g_notificationAreaIconVectorId =
                    reinterpret_cast<
                        const GUID*
                    >(
                        symbol.address
                    );
            }
        }

        if (IsTaskbarModel3IidSymbol(symbol.symbol)) {
            taskbarModel3IidMatches++;
            if (!g_taskbarModel3InterfaceId) {
                g_taskbarModel3InterfaceId =
                    reinterpret_cast<const GUID*>(symbol.address);
            }
        }

        if (IsTaskbarModel5IidSymbol(symbol.symbol) &&
            !g_taskbarModel5InterfaceId) {
            g_taskbarModel5InterfaceId =
                reinterpret_cast<const GUID*>(symbol.address);
        }

        if (
            IsNotificationAreaIconManagerMoveIconSymbol(
                symbol.symbol
            )
        ) {
            managerMoveMatches++;

            if (
                !NotificationAreaIconManager_MoveIcon
            ) {
                NotificationAreaIconManager_MoveIcon =
                    reinterpret_cast<
                        NotificationAreaIconManager_MoveIcon_t
                    >(
                        symbol.address
                    );
            }
        }

        if (IsVisibleIconsGetterSymbol(symbol.symbol)) {
            visibleGetterMatches++;
            Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_GETTER_CANDIDATE symbol=\"%s\" address=%p",
                   symbol.symbol, symbol.address);
            if (!TaskbarModel_GetVisibleIcons_Target) {
                TaskbarModel_GetVisibleIcons_Target =
                    reinterpret_cast<TaskbarModel_GetOverflowIcons_t>(
                        symbol.address);
            }
        }
    } while (
        Wh_FindNextSymbol(
            search,
            &symbol
        )
    );

    Wh_FindCloseSymbol(
        search
    );

    std::stable_sort(
        managerLifecycleSymbols.begin(), managerLifecycleSymbols.end(),
        [](const std::wstring& left, const std::wstring& right) {
            const auto rank = [](const std::wstring& name) {
                if (name.find(L"DeleteIcon") != std::wstring::npos ||
                    name.find(L"RemoveIconFromVisibleCollection") !=
                        std::wstring::npos) {
                    return 0;
                }
                if (name.find(L"Remove") != std::wstring::npos ||
                    name.find(L"Delete") != std::wstring::npos) {
                    return 1;
                }
                return 2;
            };
            return rank(left) < rank(right);
        }
    );

    const auto logLifecycleSymbols = [](
        const wchar_t* category,
        const std::vector<std::wstring>& symbols
    ) {
        constexpr unsigned int kMaxCategoryLogs = 64;
        const unsigned int logged = static_cast<unsigned int>(
            std::min<std::size_t>(symbols.size(), kMaxCategoryLogs));
        for (unsigned int i = 0; i < logged; ++i) {
            Wh_Log(
                L"TRAYKEEPER_DIAG_TASKBAR_LIFECYCLE_SYMBOL "
                L"category=%s match=%u symbol=\"%s\"",
                category, i + 1, symbols[i].c_str());
        }
        Wh_Log(
            L"TRAYKEEPER_DIAG_TASKBAR_LIFECYCLE_SYMBOLS "
            L"category=%s matches=%u logged=%u omitted=%u logLimit=64",
            category, static_cast<unsigned int>(symbols.size()), logged,
            static_cast<unsigned int>(symbols.size()) - logged);
    };

    // Keep concrete manager operations first; exclude generic WinRT lifetime
    // implementations so the bounded output is useful for lifecycle review.
    logLifecycleSymbols(L"manager", managerLifecycleSymbols);
    logLifecycleSymbols(L"manager-context", managerContextSymbols);
    logLifecycleSymbols(L"icon", iconLifecycleSymbols);
    logLifecycleSymbols(L"collection-change", collectionChangeSymbols);

    Wh_Log(
        L"TRAYKEEPER_LIVE_IDENTITY_SYMBOLS "
        L"constructorMatches=%u "
        L"queryInterfaceMatches=%u "
        L"findInterfaceMatches=%u "
        L"queryInterfaceCandidateMatches=%u "
        L"iidMatches=%u "
        L"vectorIidMatches=%u "
        L"taskbarModel3IidMatches=%u "
        L"managerMoveMatches=%u "
        L"visibleGetterMatches=%u "
        L"constructor=%p "
        L"queryInterface=%p "
        L"findInterface=%p "
        L"interfaceId=%p "
        L"vectorInterfaceId=%p "
        L"taskbarModel3InterfaceId=%p "
        L"managerMove=%p "
        L"constructorResolved=%d "
        L"managerMoveResolved=%d "
        L"interfaceIdResolved=%d "
        L"vectorInterfaceIdResolved=%d "
        L"taskbarModel3InterfaceIdResolved=%d "
        L"queryInterfaceMode=%s",
        constructorMatches,
        queryInterfaceMatches,
        findInterfaceMatches,
        queryInterfaceCandidateMatches,
        iidMatches,
        vectorIidMatches,
        taskbarModel3IidMatches,
        managerMoveMatches,
        visibleGetterMatches,
        NotificationAreaIcon2_Constructor_Target,
        NotificationAreaIcon_QueryInterface,
        NotificationAreaIcon_FindInterface,
        g_notificationAreaIconInterfaceId,
        g_notificationAreaIconVectorId,
        g_taskbarModel3InterfaceId,
        NotificationAreaIconManager_MoveIcon,
        NotificationAreaIcon2_Constructor_Target ? 1 : 0,
        NotificationAreaIconManager_MoveIcon ? 1 : 0,
        g_notificationAreaIconInterfaceId ? 1 : 0,
        g_notificationAreaIconVectorId ? 1 : 0,
        g_taskbarModel3InterfaceId ? 1 : 0,
        NotificationAreaIcon_QueryInterface
            ? L"internal-symbol"
            : (NotificationAreaIcon_FindInterface
                   ? L"find-interface-no-refcount"
                   : L"unavailable")
    );

    if (
        constructorMatches !=
            1 ||
        managerMoveMatches !=
            1 ||
        !NotificationAreaIcon2_Constructor_Target ||
        !NotificationAreaIconManager_MoveIcon ||
        !g_notificationAreaIconInterfaceId ||
        !g_notificationAreaIconVectorId
    ) {
        Wh_Log(
            L"TRAYKEEPER_LIVE_IDENTITY_REQUIRED_POINTERS_MISSING "
            L"constructor=%d "
            L"managerMove=%d "
            L"interfaceId=%d "
            L"vectorInterfaceId=%d",
            NotificationAreaIcon2_Constructor_Target ? 1 : 0,
            NotificationAreaIconManager_MoveIcon ? 1 : 0,
            g_notificationAreaIconInterfaceId ? 1 : 0,
            g_notificationAreaIconVectorId ? 1 : 0
        );
        Wh_Log(
            L"TRAYKEEPER_LIVE_IDENTITY_SYMBOLS_UNAVAILABLE"
        );

        return false;
    }

    if (TaskbarModel_GetVisibleIcons_Target) {
        if (!WindhawkUtils::SetFunctionHook(
                TaskbarModel_GetVisibleIcons_Target,
                TaskbarModel_GetVisibleIcons_Hook,
                &TaskbarModel_GetVisibleIcons_Original)) {
            Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_GETTER_HOOK_FAILED");
        } else {
            Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_GETTER_HOOK_READY matches=%u",
                   visibleGetterMatches);
        }
    } else {
        Wh_Log(L"TRAYKEEPER_DIAG_VISIBLE_GETTER_UNAVAILABLE matches=%u",
               visibleGetterMatches);
    }

    return true;
}
void LogTaskbarModuleInformation(
    HMODULE module
) {
    wchar_t modulePath[
        32768
    ]{};

    const DWORD length =
        GetModuleFileNameW(
            module,
            modulePath,
            ARRAYSIZE(
                modulePath
            )
        );

    if (
        length ==
            0 ||
        length >=
            ARRAYSIZE(
                modulePath
            )
    ) {
        Wh_Log(
            L"TRAYKEEPER_TASKBAR_MODULE "
            L"address=%p "
            L"path=\"<unavailable>\"",
            module
        );

        return;
    }

    Wh_Log(
        L"TRAYKEEPER_TASKBAR_MODULE "
        L"address=%p "
        L"path=\"%s\"",
        module,
        modulePath
    );
}

void LogWindowsBuild() {
    using RtlGetVersion_t = LONG(WINAPI*)(OSVERSIONINFOW*);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto rtlGetVersion = ntdll
        ? reinterpret_cast<RtlGetVersion_t>(
              GetProcAddress(ntdll, "RtlGetVersion"))
        : nullptr;
    OSVERSIONINFOW version{};
    version.dwOSVersionInfoSize = sizeof(version);
    if (!rtlGetVersion || rtlGetVersion(&version) != 0) {
        Wh_Log(L"TRAYKEEPER_DIAG_OS_BUILD unavailable=1");
        return;
    }
    Wh_Log(L"TRAYKEEPER_DIAG_OS_BUILD major=%lu minor=%lu build=%lu",
           version.dwMajorVersion, version.dwMinorVersion,
           version.dwBuildNumber);
}

bool HookTaskbarSymbols(
    HMODULE taskbarModule
) {
    if (
        !ResolveLiveIdentitySymbols(
            taskbarModule
        )
    ) {
        return false;
    }

    if (
        !WindhawkUtils::SetFunctionHook(
            NotificationAreaIcon2_Constructor_Target,
            NotificationAreaIcon2_Constructor_Hook,
            &NotificationAreaIcon2_Constructor_Original
        )
    ) {
        Wh_Log(
            L"TRAYKEEPER_LIVE_IDENTITY_CONSTRUCTOR_HOOK_FAILED"
        );

        return false;
    }

    WindhawkUtils::SYMBOL_HOOK
        symbolHooks[] = {
            {
                {
                    LR"(private: void __cdecl NotificationAreaIconManager2::AddIconToVisibleCollection(struct winrt::WindowsUdk::UI::Shell::implementation::NotificationAreaIcon2 *))"
                },
                &NotificationAreaIconManager_AddVisible_Original,
                NotificationAreaIconManager_AddVisible_Hook,
            },
            {
                {
                    LR"(public: virtual int __cdecl winrt::impl::produce<struct winrt::WindowsUdk::UI::Shell::implementation::TaskbarModel,struct winrt::WindowsUdk::UI::Shell::ITaskbarModel6>::get_NotificationAreaOverflowIcons(void * *))"
                },
                &TaskbarModel_GetOverflowIcons_Original,
                TaskbarModel_GetOverflowIcons_Hook,
            },
            {
                {
                    LR"(public: virtual int __cdecl winrt::impl::produce<struct winrt::WindowsUdk::UI::Shell::implementation::TaskbarModel,struct winrt::WindowsUdk::UI::Shell::ITaskbarModel5>::MoveNotificationAreaIcon(void *,int,unsigned int))"
                },
                &TaskbarModel_MoveNotificationAreaIcon_Original,
                TaskbarModel_MoveNotificationAreaIcon_Hook,
            },
        };

    if (
        !WindhawkUtils::HookSymbols(
            taskbarModule,
            symbolHooks,
            ARRAYSIZE(
                symbolHooks
            )
        )
    ) {
        Wh_Log(
            L"TRAYKEEPER_TASKBAR_HOOK_REGISTRATION_FAILED"
        );

        return false;
    }

    LogTaskbarModuleInformation(
        taskbarModule
    );

    Wh_Log(
        L"TRAYKEEPER_LIVE_IDENTITY_HOOK_REGISTERED "
        L"constructor=%p "
        L"automaticRestore=1",
        NotificationAreaIcon2_Constructor_Target
    );

    Wh_Log(L"TRAYKEEPER_DIAG_IDENTITY_CAPTURE_PATH_AVAILABLE "
           L"constructor=%p queryInterface=%p findInterface=%p "
           L"awaitingLiveMapping=1",
           NotificationAreaIcon2_Constructor_Target,
           NotificationAreaIcon_QueryInterface,
           NotificationAreaIcon_FindInterface);

    return true;
}
BOOL CALLBACK
EnumCurrentProcessTaskbarWindowProc(
    HWND hWnd,
    LPARAM lParam
) {
    DWORD processId =
        0;

    if (
        !GetWindowThreadProcessId(
            hWnd,
            &processId
        ) ||
        processId !=
            GetCurrentProcessId()
    ) {
        return TRUE;
    }

    wchar_t className[
        64
    ]{};

    if (
        GetClassNameW(
            hWnd,
            className,
            ARRAYSIZE(
                className
            )
        ) ==
        0
    ) {
        return TRUE;
    }

    if (
        _wcsicmp(
            className,
            L"Shell_TrayWnd"
        ) !=
        0
    ) {
        return TRUE;
    }

    *reinterpret_cast<HWND*>(
        lParam
    ) =
        hWnd;

    return FALSE;
}

HWND FindCurrentProcessTaskbarWindow() {
    HWND result =
        nullptr;

    EnumWindows(
        EnumCurrentProcessTaskbarWindowProc,
        reinterpret_cast<LPARAM>(
            &result
        )
    );

    return result;
}

std::size_t GetLiveMappingSize() {
    std::lock_guard<std::mutex> lock(
        g_liveMappingMutex
    );

    return
        g_liveMappings.size();
}

void LogReady() {
    std::size_t canonicalEntries =
        0;

    bool loadedFromStorage =
        false;

    {
        std::lock_guard<std::mutex> lock(
            g_canonicalMutex
        );

        canonicalEntries =
            g_canonicalOrder.size();

        loadedFromStorage =
            g_canonicalLoadedFromStorage;
    }

    const std::size_t liveMappings =
        GetLiveMappingSize();

    if (
        GetOrderingBehavior() ==
        OrderingBehavior::PreserveManual
    ) {
        Wh_Log(
            L"TRAYKEEPER_READY "
            L"processId=%lu "
            L"taskbarHooksInitialized=%d "
            L"traykeeperOrderingBehavior=preserveManual "
            L"canonicalEntries=%llu "
            L"canonicalLoadedFromStorage=%d "
            L"liveMappings=%llu",
            GetCurrentProcessId(),
            g_taskbarHooksInitialized.load(
                std::memory_order_acquire
            )
                ? 1
                : 0,
            static_cast<unsigned long long>(
                canonicalEntries
            ),
            loadedFromStorage
                ? 1
                : 0,
            static_cast<unsigned long long>(
                liveMappings
            )
        );
    } else {
        Wh_Log(
            L"TRAYKEEPER_READY "
            L"processId=%lu "
            L"taskbarHooksInitialized=%d "
            L"traykeeperOrderingBehavior=lockAll "
            L"canonicalEntries=%llu "
            L"canonicalLoadedFromStorage=%d "
            L"liveMappings=%llu",
            GetCurrentProcessId(),
            g_taskbarHooksInitialized.load(
                std::memory_order_acquire
            )
                ? 1
                : 0,
            static_cast<unsigned long long>(
                canonicalEntries
            ),
            loadedFromStorage
                ? 1
                : 0,
            static_cast<unsigned long long>(
                liveMappings
            )
        );
    }
}

bool TryInitializeTaskbarHooks(
    bool applyImmediately
) {
    if (
        g_taskbarHooksInitialized.load(
            std::memory_order_acquire
        )
    ) {
        return true;
    }

    bool expected =
        false;

    if (
        !g_taskbarHooksInitializing
             .compare_exchange_strong(
                 expected,
                 true,
                 std::memory_order_acq_rel
             )
    ) {
        return false;
    }

    HMODULE taskbarModule =
        GetModuleHandleW(
            L"taskbar.dll"
        );

    if (
        !taskbarModule
    ) {
        Wh_Log(
            L"TRAYKEEPER_TASKBAR_DLL_NOT_READY "
            L"processId=%lu",
            GetCurrentProcessId()
        );

        g_taskbarHooksInitializing.store(
            false,
            std::memory_order_release
        );

        return false;
    }

    if (
        !HookTaskbarSymbols(
            taskbarModule
        )
    ) {
        Wh_Log(
            L"TRAYKEEPER_TASKBAR_HOOK_INITIALIZATION_FAILED "
            L"phase=hook-registration processId=%lu",
            GetCurrentProcessId()
        );
        g_taskbarHooksInitializing.store(
            false,
            std::memory_order_release
        );

        return false;
    }

    if (
        applyImmediately
    ) {
        if (
            !Wh_ApplyHookOperations()
        ) {
            Wh_Log(
                L"TRAYKEEPER_TASKBAR_HOOK_APPLY_FAILED "
                L"processId=%lu",
                GetCurrentProcessId()
            );

            g_taskbarHooksInitializing.store(
                false,
                std::memory_order_release
            );

            return false;
        }
    }

    g_taskbarHooksInitialized.store(
        true,
        std::memory_order_release
    );

    g_taskbarHooksInitializing.store(
        false,
        std::memory_order_release
    );

    if (
        applyImmediately
    ) {
        Wh_Log(
            L"TRAYKEEPER_TASKBAR_HOOKS_READY "
            L"processId=%lu "
            L"applyImmediately=1 "
            L"liveIdentityMapping=1",
            GetCurrentProcessId()
        );
    } else {
        Wh_Log(
            L"TRAYKEEPER_TASKBAR_HOOKS_REGISTERED "
            L"processId=%lu "
            L"applyImmediately=0 "
            L"liveIdentityMapping=1",
            GetCurrentProcessId()
        );
    }

    return true;
}

HWND WINAPI CreateWindowExW_Hook(
    DWORD dwExStyle,
    LPCWSTR lpClassName,
    LPCWSTR lpWindowName,
    DWORD dwStyle,
    int X,
    int Y,
    int nWidth,
    int nHeight,
    HWND hWndParent,
    HMENU hMenu,
    HINSTANCE hInstance,
    LPVOID lpParam
) {
    HWND hWnd =
        CreateWindowExW_Original(
            dwExStyle,
            lpClassName,
            lpWindowName,
            dwStyle,
            X,
            Y,
            nWidth,
            nHeight,
            hWndParent,
            hMenu,
            hInstance,
            lpParam
        );

    if (
        !hWnd ||
        !lpClassName ||
        IS_INTRESOURCE(
            lpClassName
        ) ||
        _wcsicmp(
            lpClassName,
            L"Shell_TrayWnd"
        ) !=
            0
    ) {
        return hWnd;
    }

    DWORD processId =
        0;

    GetWindowThreadProcessId(
        hWnd,
        &processId
    );

    if (
        processId !=
        GetCurrentProcessId()
    ) {
        return hWnd;
    }

    Wh_Log(
        L"TRAYKEEPER_SHELL_WINDOW_CREATED "
        L"processId=%lu "
        L"hWnd=%p",
        processId,
        hWnd
    );

    if (
        !g_taskbarHooksInitialized.load(
            std::memory_order_acquire
        )
    ) {
        if (
            TryInitializeTaskbarHooks(
                true
            )
        ) {
            StartRegistryDiagnostics();
            LogReady();
        }
    }

    return hWnd;
}

void ShutdownPendingNewIconPlacements() {
    StopPendingNewIconRetry();
    HANDLE timerQueue = nullptr;
    {
        std::lock_guard<std::mutex> lifecycleLock(
            g_pendingNewIconPlacementLifecycleMutex);
        g_pendingNewIconPlacementShuttingDown.store(
            true, std::memory_order_release);
        timerQueue = g_pendingNewIconPlacementTimerQueue;
        g_pendingNewIconPlacementTimerQueue = nullptr;
    }

    if (timerQueue) {
        DeleteTimerQueueEx(timerQueue, INVALID_HANDLE_VALUE);
    }

    std::map<std::wstring, PendingNewIconPlacement> pending;
    {
        std::lock_guard<std::mutex> lock(g_pendingNewIconPlacementMutex);
        pending.swap(g_pendingNewIconPlacements);
        g_pendingNewIconPlacementCount.store(0, std::memory_order_relaxed);
    }
    for (auto& item : pending) {
        ReleasePendingNewIconPlacement(item.second);
    }
}

}  // namespace

BOOL Wh_ModInit() {
    Wh_Log(
        L"TrayKeeper 0.2.10 initializing "
        L"processId=%lu",
        GetCurrentProcessId()
    );
    LogWindowsBuild();

    g_pendingNewIconPlacementShuttingDown.store(
        false, std::memory_order_release);
    g_pendingNewIconRetryStopping.store(false, std::memory_order_release);
    g_pendingRetryWindow.store(nullptr, std::memory_order_release);
    g_pendingNewIconPlacementTimerQueue = CreateTimerQueue();
    Wh_Log(L"TRAYKEEPER_DIAG_NEW_ICON_DEFERRED_TIMER_QUEUE ready=%d",
           g_pendingNewIconPlacementTimerQueue ? 1 : 0);

    g_taskbarHooksInitializing.store(
        false,
        std::memory_order_release
    );

    g_identityCaptureReadyLogged.store(false, std::memory_order_release);

    g_taskbarHooksInitialized.store(
        false,
        std::memory_order_release
    );

    g_blockedMoveCount.store(
        0,
        std::memory_order_release
    );

    g_allowedMoveCount.store(
        0,
        std::memory_order_release
    );

    g_learnedMoveCount.store(
        0,
        std::memory_order_release
    );

    g_skippedLearningCount.store(
        0,
        std::memory_order_release
    );

    g_liveConstructorCount.store(
        0,
        std::memory_order_release
    );

    g_liveMappingCount.store(
        0,
        std::memory_order_release
    );

    g_liveMappedMoveCount.store(
        0,
        std::memory_order_release
    );

    g_registryFallbackMoveCount.store(
        0,
        std::memory_order_release
    );

    g_visibleAddCount.store(
        0,
        std::memory_order_release
    );

    g_overflowGetterCount.store(
        0,
        std::memory_order_release
    );

    g_restoreObservationCount.store(
        0,
        std::memory_order_release
    );

    g_restoreKnownCandidateCount.store(
        0,
        std::memory_order_release
    );

    g_restoreNewIconCount.store(
        0,
        std::memory_order_release
    );

    g_restoreSkipCount.store(
        0,
        std::memory_order_release
    );

    g_restoreMoveAttemptCount.store(
        0,
        std::memory_order_release
    );

    g_restoreMoveObservedCount.store(
        0,
        std::memory_order_release
    );

    g_restoreMoveVerifiedCount.store(
        0,
        std::memory_order_release
    );

    g_internalForwardedMoveCount.store(
        0,
        std::memory_order_release
    );

    g_restoreSuppressedTaskbarMoveCount.store(
        0,
        std::memory_order_release
    );

    ClearLiveMappings();

    LoadSettings();

    Wh_Log(L"TRAYKEEPER_IDENTITY_V1_DIAGNOSTIC_MODE active=%d v200PersistenceBlocked=%d v200MigrationBlocked=%d",
        kIdentityV1DiagnosticsEnabled ? 1 : 0,
        kIdentityV1DiagnosticsEnabled ? 1 : 0,
        kIdentityV1DiagnosticsEnabled ? 1 : 0);

    const bool identityV1SelfTestPassed = RunIdentityV1SelfTests();
    g_identityV1SelfTestPassed.store(identityV1SelfTestPassed, std::memory_order_release);
    Wh_Log(L"TRAYKEEPER_IDENTITY_V1_SELFTEST passed=%d tests=serialization,parsing,uuid,uid,retired,unresolved",
        identityV1SelfTestPassed ? 1 : 0);

    InitializeIdentityV1Diagnostics();
    LogIdentityV1MigrationPreview();
    {
        std::vector<wchar_t> v200Buffer(kMaximumStoredOrderChars, L'\0');
        const std::size_t v200Length = Wh_GetStringValue(
            kCanonicalOrderValueName, v200Buffer.data(), v200Buffer.size());
        Wh_Log(L"TRAYKEEPER_DIAG_V200_PRE_INIT readable=%d length=%llu value=\"%s\"",
               v200Length != 0 ? 1 : 0,
               static_cast<unsigned long long>(v200Length),
               v200Length != 0 ? v200Buffer.data() : L"");
    }
    InitializeCanonicalState();
    LogIdentityV1V200PostInitializationCheck();
    StartIdentityV1DiagnosticWorker();

    if (
        !WindhawkUtils::SetFunctionHook(
            CreateWindowExW,
            CreateWindowExW_Hook,
            &CreateWindowExW_Original
        )
    ) {
        Wh_Log(
            L"TRAYKEEPER_CREATEWINDOW_HOOK_FAILED "
            L"processId=%lu",
            GetCurrentProcessId()
        );

        return FALSE;
    }

    HWND existingTaskbarWindow =
        FindCurrentProcessTaskbarWindow();

    if (
        existingTaskbarWindow
    ) {
        Wh_Log(
            L"TRAYKEEPER_EXISTING_PRIMARY_SHELL "
            L"processId=%lu "
            L"hWnd=%p",
            GetCurrentProcessId(),
            existingTaskbarWindow
        );

        if (
            !TryInitializeTaskbarHooks(
                false
            )
        ) {
            return FALSE;
        }
    } else {
        Wh_Log(
            L"TRAYKEEPER_TASKBAR_HOOKS_DEFERRED "
            L"processId=%lu "
            L"reason=\"Shell_TrayWnd-not-created-yet\"",
            GetCurrentProcessId()
        );
    }

    Wh_Log(
        L"TRAYKEEPER_BOOTSTRAP_READY "
        L"processId=%lu "
        L"taskbarHooksInitialized=%d",
        GetCurrentProcessId(),
        g_taskbarHooksInitialized.load(
            std::memory_order_acquire
        )
            ? 1
            : 0
    );

    return TRUE;
}

void Wh_ModAfterInit() {
    if (
        !g_taskbarHooksInitialized.load(
            std::memory_order_acquire
        )
    ) {
        HWND taskbarWindow =
            FindCurrentProcessTaskbarWindow();

        if (
            taskbarWindow
        ) {
            TryInitializeTaskbarHooks(
                true
            );
        }
    }

    if (
        g_taskbarHooksInitialized.load(
            std::memory_order_acquire
        )
    ) {
        StartRegistryDiagnostics();
        LogReady();
    }
}

void Wh_ModSettingsChanged() {
    LoadSettings();

    InitializeIdentityV1Diagnostics();
    LogIdentityV1MigrationPreview();
    InitializeCanonicalState();
    LogIdentityV1V200PostInitializationCheck();

    LogReady();
}

void Wh_ModUninit() {
    StopIdentityV1DiagnosticWorker();
    StopRegistryDiagnostics(L"mod-uninit");
    ShutdownPendingNewIconPlacements();
    ReleaseCachedTaskbarModel6();

    std::size_t canonicalEntries =
        0;

    {
        std::lock_guard<std::mutex> lock(
            g_canonicalMutex
        );

        canonicalEntries =
            g_canonicalOrder.size();
    }

    const std::size_t liveMappings =
        GetLiveMappingSize();

    Wh_Log(
        L"TrayKeeper Diagnostics stopped; "
        L"processId=%lu "
        L"blockedMoves=%llu "
        L"allowedMoves=%llu "
        L"learnedMoves=%llu "
        L"skippedLearning=%llu "
        L"liveConstructors=%llu "
        L"liveMappingsObserved=%llu "
        L"liveMappingsStored=%llu "
        L"liveMappedMoves=%llu "
        L"registryFallbackMoves=%llu "
        L"restoreMoveAttempts=%llu "
        L"restoreMovesObserved=%llu "
        L"restoreMovesVerified=%llu "
        L"internalForwardedMoves=%llu "
        L"restoreSuppressedTaskbarMoves=%llu "
        L"canonicalEntries=%llu "
        L"taskbarHooksInitialized=%d",
        GetCurrentProcessId(),
        g_blockedMoveCount.load(
            std::memory_order_relaxed
        ),
        g_allowedMoveCount.load(
            std::memory_order_relaxed
        ),
        g_learnedMoveCount.load(
            std::memory_order_relaxed
        ),
        g_skippedLearningCount.load(
            std::memory_order_relaxed
        ),
        g_liveConstructorCount.load(
            std::memory_order_relaxed
        ),
        g_liveMappingCount.load(
            std::memory_order_relaxed
        ),
        static_cast<unsigned long long>(
            liveMappings
        ),
        g_liveMappedMoveCount.load(
            std::memory_order_relaxed
        ),
        g_registryFallbackMoveCount.load(
            std::memory_order_relaxed
        ),
        g_restoreMoveAttemptCount.load(
            std::memory_order_relaxed
        ),
        g_restoreMoveObservedCount.load(
            std::memory_order_relaxed
        ),
        g_restoreMoveVerifiedCount.load(
            std::memory_order_relaxed
        ),
        g_internalForwardedMoveCount.load(
            std::memory_order_relaxed
        ),
        g_restoreSuppressedTaskbarMoveCount.load(
            std::memory_order_relaxed
        ),
        static_cast<unsigned long long>(
            canonicalEntries
        ),
        g_taskbarHooksInitialized.load(
            std::memory_order_relaxed
        )
            ? 1
            : 0
    );

    ClearLiveMappings();
}




