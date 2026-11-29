import React, { Fragment, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, Link, Navigate, Route, Routes, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api, SESSION_EXPIRED_STORAGE_KEY } from './lib/api.js';
import {
  formatBuildDateDetail,
  formatCommitDetail,
  formatProductVersionLabel
} from './lib/productVersionView.js';
import {
  formatReleaseChannelLabel,
  formatUpdateAvailabilityNotice,
  formatUpdateStatusMessage,
  formatUpdateCheckFeedback
} from './lib/updateStatusView.js';
import {
  canManageProductUpdates,
  settingsLifecycleVisibility,
  UPDATE_MANAGEMENT_DISABLED_HINT,
  UPDATE_MANAGEMENT_RESTRICTED_MESSAGE
} from './lib/updateManagementUi.js';
import { startSessionActivityTracking } from './lib/sessionActivity.js';
import {
  CHANGE_PASSWORD_PATH,
  postLoginDestination,
  shouldForceChangePassword
} from './lib/passwordChangeGate.js';
import { DashboardEvidencePage, OverviewPage } from './overview/OverviewPage.jsx';
import {
  SEARCH_FIELDS,
  FIELD_BY_NAME,
  EXPORT_COLUMN_OPTIONS,
  DEFAULT_EXPORT_COLUMNS,
  OPERATOR_LABELS,
  buildDslFromConditions,
  defaultOperatorFor,
  newCondition,
  chipLabel
} from './lib/iocSearchDslClient.js';
import { getIocStatusCardPresentation } from './lib/iocStatusCard.js';
import { iocDetailHref } from './lib/iocDetailLink.js';
import {
  DISCOVERY_STATUS_OPTIONS,
  DISCOVERY_TYPE_OPTIONS,
  MALWARE_FAMILY_DISCOVERY_PAGE_SIZE,
  buildDiscoveryQueryParams,
  buildDiscoveryUrlSearchParams,
  formatAssociatedIocCount,
  formatDiscoveryEvidence,
  malwareFamilyDetailHref,
  malwareFamilySourceLabelHref,
  parseDiscoveryUrlState,
  reportedAsLabels
} from './lib/malwareFamilyDiscovery.js';
import { RelationshipScopeFilter, RelationshipScopePills } from './components/catalog/RelationshipScope.jsx';
import {
  THREAT_ACTOR_DISCOVERY_PAGE_SIZE,
  threatActorDetailHref
} from './lib/threatActorDiscovery.js';
import {
  summarizeCustomThreatFeeds,
  customFeedStatePresentation,
  customFeedLastResultPresentation,
  customFeedMetadataParts
} from './lib/customThreatFeedsView.js';
import {
  CONFIDENCE_OPTIONS,
  getIocConfidencePresentation,
  formatConfidenceAuditMetadata,
  confidenceBadgeStyle,
  confidenceLabel
} from './lib/iocConfidenceCard.js';
import { getIpEnrichmentEligibility, getAbuseIpdbEligibility } from './lib/ipEnrichmentTarget.js';
import { isRdapEligibleObservable } from './lib/iocProviderApplicability.js';
import { virusTotalGuiHref } from './lib/virustotalGuiLink.js';
import {
  hasUsefulWebAnalysis,
  formatBehaviorTagLabel,
  shortenContentSha256,
  formatHttpStatusLabel,
  formatContentLengthLabel,
  normalizeRedirectChainView,
  normalizeOutgoingLinksView,
  webAnalysisUntrustedUrlDisplay
} from './lib/virustotalWebAnalysis.js';
import { copyTextToClipboard } from './lib/iocCopyFeedback.js';
import {
  normalizeVisibleClassifications,
  buildThreatClassificationModalState,
  buildThreatClassificationSavePayload,
  mergeThreatClassificationModalOptions,
  formatThreatClassificationBadgeLabel
} from './lib/classificationSummary.js';
import {
  buildThreatClassificationReorderPayload,
  mergeThreatClassificationPickerOptions,
  mergeVisibleThreatClassificationOrder,
  sortThreatClassificationsForDisplay
} from './lib/threatClassificationOrder.js';
import {
  MULTI_SELECT_MAX_CHIPS,
  multiSelectListMaxHeight,
  filterMultiSelectOptions,
  toggleMultiSelectValue,
  summarizeMultiSelectChips
} from './lib/searchableMultiSelect.js';
import { ThreatClassificationSortableTable } from './components/threatClassifications/ThreatClassificationSortableTable.jsx';
import { IOC_SOURCE_TIMESTAMP_PRESENTATION } from './lib/iocSourceTimestampPresentation.js';
import { IOC_LIST_TIMESTAMP_PRESENTATION, resolveIocListTimestamp } from './lib/iocListTimestampPresentation.js';
import { buildWatchlistStarModel, planWatchlistToggle, watchlistToggleErrorMessage } from './lib/watchlistStar.js';
import { watchlistViewMode, watchlistPageAfterRemoval, WATCHLIST_EMPTY } from './lib/watchlistPageView.js';
import { formatIocDetailDateTime } from './lib/iocDetailTimestamps.js';
import { resolveCanonicalDetailRedirect } from './lib/fileArtifactDetailRedirect.js';
import { buildIntegrationRunNowPayload } from './lib/integrationRunNowPayload.js';
import { getWithTransientRetry } from './lib/apiRetry.js';
import { createLatestOnly } from './lib/latestOnly.js';
import { computeJobDurationMs, formatJobDuration } from './lib/integrationJobDuration.js';
import {
  presentQueueJobResult,
  presentQueueJobReason,
  buildQueueJobDetailMetrics,
  formatQueueTrigger,
  formatQueueRunMode
} from './lib/jobQueueResult.js';
import { buildIocTagBadges, formatTagSourcesCell } from './lib/iocTagBadges.js';
import { resolveRowPasswordAction, clearTemporaryPasswordState } from './lib/passwordResetActions.js';
import { submitChangePassword } from './lib/changePasswordForm.js';
import { resolveUserRowControls } from './lib/userRowControls.js';
import { buttonClassName, confirmButtonVariant, feedActiveToggleButtonProps } from './lib/uiButtons.js';
import {
  BULK_TRIAGE_MAX,
  IOC_LIST_BROWSE_CONTEXT,
  parseIocRowId,
  toggleSelectedId,
  selectPageIds,
  pageSelectionState,
  formatBulkTriageSummary,
  remainingSelectedAfterBulk,
  bulkConfirmDisabled,
  iocListResultContextKey,
  selectedIdsForResultContext,
  bulkIocIdsForVisiblePage,
  formatPageSelectionLabel,
  SELECTION_MODE_NONE,
  SELECTION_MODE_PAGE,
  SELECTION_MODE_ALL_MATCHING,
  iocListQueryContextKey,
  shouldOfferSelectAllMatching,
  formatSelectAllMatchingActionLabel,
  formatAllMatchingSelectionLabel,
  applySelectionForContexts,
  queryWideBulkPath,
  buildQueryWideBulkPayload,
  formatQueryWideConfirmTitle,
  formatQueryWideConfirmDescription,
  formatQueryWideConfirmButton,
  formatQueryWideAsyncToast,
  QUERY_WIDE_PREVIEW_LOADING,
  QUERY_WIDE_PREVIEW_ERROR,
  QUERY_WIDE_PREVIEW_UNSUPPORTED,
  isFiniteExactMatchCount,
  searchHasMoreMatchesThanPage,
  bindQueryWidePreview,
  resolvedExactMatchCount,
  buildQueryWidePreviewPayload,
  formatQueryWidePreviewLoadingLabel,
  queryWidePreviewFromSuccess,
  queryWidePreviewFromFailure,
  shouldRequestQueryWidePreview,
  queryWideExecutedQuery,
  exactCountFromDeepSearchResult
} from './lib/iocBulkTriage.js';
import {
  savedSearchCreatePayload,
  savedSearchErrorMessage,
  SAVED_SEARCH_DELETE_CONFIRM_INITIAL,
  captureSavedSearchDeleteTarget,
  savedSearchDeleteConfirmCopy,
  savedSelectedIdAfterDelete,
  createSavedSearchDeleteConfirmController
} from './lib/iocSavedSearches.js';
import {
  canCloseModal,
  modalSizeClass,
  resolveModalInitialFocus,
  trapFocusKeydown
} from './lib/modalOverlay.js';
import {
  iocSourceConfirmModalOnClose,
  iocSourceFormModalOnClose
} from './lib/iocSourceFormModal.js';
import { formModalOnClose } from './lib/formModalClose.js';
import {
  CREATE_USER_ROLES,
  EMPTY_CREATE_USER_FORM,
  buildCreateUserPayload,
  createUserErrorFocusField,
  createUserErrorMessage,
  isCreateUserFormValid
} from './lib/createUserForm.js';
import { feedFieldDomIds, mergeAriaDescribedBy } from './lib/feedFormField.js';
import {
  emptyFeedForm,
  feedToForm,
  setFilterMode as setFeedFilterMode,
  filterModeLabel,
  toggleFeedFormat,
  feedHasJsonFormat,
  feedHasStixFormat,
  normalizeFeedFormats,
  validateFeedForm,
  buildFeedPayload
} from './lib/publishedFeedForm.js';
import { DELETE_USER_CONFIRM_PREFER_CANCEL, deleteUserConfirmCopy } from './lib/deleteUserConfirm.js';
import { APP_CONFIRM_INITIAL, createAppConfirmController } from './lib/appConfirm.js';
import { createAppFeedbackController, feedbackRoleForTone } from './lib/appFeedback.js';
import { buildEmptyStateModel } from './lib/emptyState.js';
import {
  AUDIT_RETENTION_KEEP_FOREVER,
  AUDIT_RETENTION_CUSTOM,
  AUDIT_RETENTION_PRESETS,
  AUDIT_RETENTION_MAX_DAYS,
  retentionSelectionFromDays,
  describeRetention,
  isRetentionReduction,
  resolveTargetDays
} from './lib/auditLogRetentionUi.js';
import { canChangeSystemTimezone, formatCurrentUtc, formatCurrentSystemTime } from './lib/systemTimezoneUi.js';
import {
  formatTlsStatusLabel,
  tlsStatusTone,
  canReplaceTlsCertificate,
  describeTlsSource,
  readPemFile
} from './lib/tlsCertificateUi.js';
import {
  API_KEYS_PAGE_DESCRIPTION,
  ACCESS_PROFILE_OPTIONS,
  isMcpAccessProfile,
  apiKeyCreatePayload,
  accessProfilePermissionSummary,
  accessProfileLabel,
  accessProfileRequiresOwner,
  buildOwnerSelectOptions,
  nextOwnerPublicIdForProfileChange,
  API_DOCS_PATH,
  MCP_ENDPOINT_PATH,
  MCP_HELP_TEXT
} from './lib/apiKeysPage.js';
import { AppConfirmContext, AppFeedbackContext, useAppConfirm, useAppFeedback } from './lib/appChromeContext.jsx';
import {
  IOC_STATS_RECALCULATE_SUCCESS_TOAST,
  IOC_STATS_RECALCULATE_ALREADY_RUNNING_TOAST,
  iocStatsRecalculateButtonLabel,
  shouldDisableIocStatsRecalculateButton,
  runIocStatsRecalculateRequest
} from './lib/iocStatsRecalculate.js';
import {
  DEFAULT_SOURCE_COLOR,
  isValidHexColor,
  normalizeHexColor,
  sourceBadgeStyle as sourceColorBadgeStyle,
  buildSourceColorIndex,
  resolveSourceBadgeStyle
} from './lib/sourceBadge.js';
import EnrichmentProvidersPageView from './components/EnrichmentProvidersPage.jsx';
import EnrichmentUsagePageView from './components/EnrichmentUsagePage.jsx';
import SystemHealthPageView from './components/SystemHealthPage.jsx';
import BackupRestorePageView from './components/BackupRestorePage.jsx';
import InitialSetupPage from './components/InitialSetupPage.jsx';
import TimezoneSelector from './components/TimezoneSelector.jsx';
import { NavIcons } from './components/NavIcons.jsx';
import ThreatLibraryPageView from './components/threatLibrary/ThreatLibraryPage.jsx';
import ThreatLibraryReportPageView from './components/threatLibrary/ThreatLibraryReportPage.jsx';
import ThreatLibraryAiSettingsView from './components/threatLibrary/ThreatLibraryAiSettings.jsx';
import { IocHeader } from './components/iocDetails/IocHeader.jsx';
import { IocStatusSummary } from './components/iocDetails/IocStatusSummary.jsx';
import { ActiveSourcesTable, IocSummaryStrip } from './components/iocDetails/ActiveSourcesTable.jsx';
import { reportedAsLabel } from './lib/iocOverviewLayout.js';
import { IocTimestampCards } from './components/iocDetails/IocTimestampCards.jsx';
import { IocMetadataCards, AttributionEntityBadges } from './components/iocDetails/IocMetadataCards.jsx';
import { SourceEntityCatalogLinkDialog } from './components/iocDetails/SourceEntityCatalogLinkDialog.jsx';
import {
  catalogLinkSuccessMessage,
  formatCatalogLinkAuditSummary,
  mergeAttributionFields
} from './lib/sourceEntityCatalogLink.js';
import {
  getAnalystThreatActorIdsFromSummary,
  getAnalystMalwareFamilyIdsFromSummary,
  getMalwareFamiliesFromSummary
} from './lib/iocAttributionSummary.js';
import {
  MALWARE_FAMILY_PICKER_DEBOUNCE_MS,
  buildMalwareFamilyPickerParams,
  mergeMalwareFamilyLabels,
  toMalwareFamilyPickerOptions
} from './lib/malwareFamilyPicker.js';
import talonHoundLogo from './assets/talonhound-logo.png';
import { formatSidebarRoleLabel, userInitialsFromEmail } from './lib/sidebarAccount.js';
import {
  formatUserDateTime,
  notifyTimezoneChanged,
  getSystemTimezone,
  setSystemTimezoneCache,
  systemLocalInputToUtcIso,
  utcIsoToSystemLocalInput,
  TIMEZONE_CHANGED_EVENT
} from './lib/formatDate.js';
import {
  presentFeedLastResult,
  resolveFeedLastResult,
  resolveLastResultHealthState,
  FEED_RESULT_TONE_COLORS,
  FEED_RESULT_METRIC_TOOLTIPS
} from './lib/feedLastResult.js';
import {
  AUDIT_DEFAULT_RANGE,
  AUDIT_DEFAULT_PAGE_SIZE,
  AUDIT_PAGE_SIZE_OPTIONS,
  AUDIT_RANGE_OPTIONS,
  AUDIT_EMPTY_STATE,
  auditRangeLabel,
  resolvePresetRange,
  validateCustomRange,
  auditFooterText,
  initialCursorStack,
  currentCursor,
  canGoPrevious,
  goNext,
  goPrevious
} from './lib/auditLogsView.js';
import {
  auditActorLabel,
  isThreatLibraryAuditRow,
  threatLibraryDetailRows,
  threatLibraryOutcomeSample
} from './lib/auditThreatLibraryDetail.js';
import './AppShell.css';
import './components/LoginPage.css';
import './components/enrichmentProviders/enrichmentProviders.css';
import {
  EMPTY_TAG_FORM,
  TAG_MANAGER_PAGE_SIZE,
  TAG_MANAGER_SEARCH_DEBOUNCE_MS,
  TAG_MANAGER_TABLE_COLUMNS,
  buildTagFormFromTag,
  buildTagManagerQueryParams,
  buildTagManagerUrlSearchParams,
  buildTagSavePayload,
  clampTagManagerPage,
  formatTagManagerShowingLabel,
  parseTagManagerUrlState
} from './lib/tagManagerList.js';
import {
  EMPTY_THREAT_ACTOR_FORM,
  THREAT_ACTOR_MANAGER_PAGE_SIZE,
  THREAT_ACTOR_MANAGER_SEARCH_DEBOUNCE_MS,
  buildThreatActorManagerQueryParams,
  buildThreatActorManagerUrlSearchParams,
  clampThreatActorManagerPage,
  formatThreatActorAliases,
  formatThreatActorManagerShowingLabel,
  parseThreatActorManagerUrlState
} from './lib/threatActorManagerList.js';
import {
  THREAT_ACTOR_ALIASES_CLAMP_CLASS,
  THREAT_ACTOR_DESCRIPTION_CLAMP_CLASS,
  THREAT_ACTOR_PAGE_CLASS,
  THREAT_ACTOR_TABLE_CLASS,
  THREAT_ACTOR_ACTIONS_COL_CLASS,
  THREAT_ACTOR_ACTION_BUTTONS_CLASS,
  THREAT_ACTOR_ACTIONS_COL_WIDTH_PX,
  buildThreatActorDescriptionModalState,
  formatThreatActorAliasesCell,
  formatThreatActorDescriptionCell,
  threatActorDescriptionModalTitle
} from './lib/threatActorTableDisplay.js';
import {
  EMPTY_MALWARE_FAMILY_FORM,
  MALWARE_FAMILY_MANAGER_PAGE_SIZE,
  MALWARE_FAMILY_MANAGER_SEARCH_DEBOUNCE_MS,
  buildMalwareFamilyManagerQueryParams,
  buildMalwareFamilyManagerUrlSearchParams,
  clampMalwareFamilyManagerPage,
  formatMalwareFamilyAliases,
  formatMalwareFamilyManagerShowingLabel,
  parseMalwareFamilyManagerUrlState
} from './lib/malwareFamilyManagerList.js';
import {
  MALWARE_FAMILY_ALIASES_CLAMP_CLASS,
  MALWARE_FAMILY_DESCRIPTION_CLAMP_CLASS,
  MALWARE_FAMILY_PAGE_CLASS,
  MALWARE_FAMILY_TABLE_CLASS,
  MALWARE_FAMILY_ACTIONS_COL_CLASS,
  MALWARE_FAMILY_ACTION_BUTTONS_CLASS,
  MALWARE_FAMILY_ACTIONS_COL_WIDTH_PX,
  buildMalwareFamilyDescriptionModalState,
  formatMalwareFamilyAliasesCell,
  formatMalwareFamilyDescriptionCell,
  formatMalwareFamilyReferenceLine,
  malwareFamilyDescriptionModalTitle
} from './lib/malwareFamilyTableDisplay.js';
import {
  ACTION_CENTER_FILTERS,
  ACTION_CENTER_PAGE_SIZE,
  actionCenterPollIntervalMs,
  actionCenterStatusBadgeStyle,
  actionCenterTaskIdFromSearch,
  actionCenterTaskRowStyle,
  buildActionCenterListParams,
  formatActionCenterStatus,
  formatExpiresIn,
  formatFileSize,
  taskTypeLabel,
  truncateQuery
} from './lib/actionCenter.js';
import {
  isDeepSearchResponse,
  isDeepSearchPending,
  shouldShowIocListResultChrome,
  deepSearchNotice,
  deepSearchResultsPath,
  deepSearchActionCenterPath,
  mergeActionCenterItems,
  deepSearchMatchLabel,
  deepSearchDurationLabel
} from './lib/deepSearch.js';
import { buildIocListEffectivePagination } from './lib/iocListEffectivePagination.js';
import {
  EXPIRATION_MODE_OPTIONS,
  EXPIRATION_TYPE_OVERRIDE_TYPES,
  EXPIRATION_TYPE_OVERRIDE_MODES,
  defaultExpirationDraft,
  defaultTypeOverridesDraft,
  buildExpirationFullPatchPayload,
  buildExpirationTypePoliciesPayload,
  formatTypeOverridePreview,
  expirationShowsTtlDays,
  expirationShowsGraceDays,
  expirationModeOptionDisabled,
  expirationPolicyModeHint
} from './lib/feedExpirationPolicyUi.js';
import { IntelligenceTabPanel } from './intelligenceTab.jsx';
import UrlscanEnrichmentCard from './components/UrlscanEnrichmentCard.jsx';

// Shared, process-wide cache for the source-color catalog so the many screens
// that render source badges resolve identical colors without each refetching.
let sourceColorCatalogCache = null;
let sourceColorCatalogPromise = null;

async function fetchSourceColorCatalog(force = false) {
  if (!force && Array.isArray(sourceColorCatalogCache)) return sourceColorCatalogCache;
  if (!force && sourceColorCatalogPromise) return sourceColorCatalogPromise;
  sourceColorCatalogPromise = api.get('/source-colors')
    .then((res) => {
      sourceColorCatalogCache = Array.isArray(res.data?.colors) ? res.data.colors : [];
      return sourceColorCatalogCache;
    })
    .catch(() => {
      sourceColorCatalogCache = sourceColorCatalogCache || [];
      return sourceColorCatalogCache;
    })
    .finally(() => { sourceColorCatalogPromise = null; });
  return sourceColorCatalogPromise;
}

/** Invalidate the cached catalog after a color edit so badges refresh. */
function invalidateSourceColorCatalog() {
  sourceColorCatalogCache = null;
  sourceColorCatalogPromise = null;
}

/** React hook returning a name->color index for source badges. */
function useSourceColorIndex() {
  const [entries, setEntries] = useState(sourceColorCatalogCache || []);
  useEffect(() => {
    let alive = true;
    fetchSourceColorCatalog().then((list) => { if (alive) setEntries(list); });
    return () => { alive = false; };
  }, []);
  return useMemo(() => buildSourceColorIndex(entries), [entries]);
}

/**
 * Shared color picker used by every source/feed edit form: native color input +
 * editable hex text field + live badge preview. Empty means "use fallback".
 * Reports validity so callers can block invalid saves.
 *
 * @param {{ value: string, onChange: (next: string) => void, previewLabel?: string,
 *   disabled?: boolean, label?: string, helper?: string, ui?: object }} props
 */
function SourceColorField({ value, onChange, previewLabel = 'Source', disabled = false, label = 'Badge color', helper }) {
  const raw = value == null ? '' : String(value);
  const trimmed = raw.trim();
  const isEmpty = trimmed === '';
  const valid = isEmpty || isValidHexColor(trimmed);
  const effectiveColor = valid && !isEmpty ? normalizeHexColor(trimmed) : DEFAULT_SOURCE_COLOR;
  const previewStyle = sourceColorBadgeStyle(effectiveColor);
  const colorInputValue = isValidHexColor(trimmed) ? normalizeHexColor(trimmed) : DEFAULT_SOURCE_COLOR;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      {label ? <span style={{ fontSize: 12, color: '#94a3b8' }}>{label}</span> : null}
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
        <input
          type="color"
          aria-label={`${label} color picker`}
          value={colorInputValue}
          disabled={disabled}
          onChange={(e) => onChange(String(e.target.value || '').toLowerCase())}
          style={{ width: 42, height: 32, padding: 0, border: '1px solid #334155', borderRadius: 6, background: 'transparent', cursor: disabled ? 'not-allowed' : 'pointer' }}
        />
        <input
          type="text"
          value={raw}
          disabled={disabled}
          placeholder={DEFAULT_SOURCE_COLOR}
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
          style={{
            width: 120,
            padding: '6px 8px',
            borderRadius: 6,
            border: `1px solid ${valid ? '#334155' : '#b91c1c'}`,
            background: '#0b1220',
            color: '#e2e8f0',
            fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace",
            fontSize: 13
          }}
        />
        <span style={{ display: 'inline-flex', borderRadius: 999, padding: '3px 10px', fontSize: 12, fontWeight: 700, ...previewStyle }}>
          {previewLabel || 'Source'}
        </span>
        {isEmpty ? <span style={{ fontSize: 11, color: '#64748b' }}>Default</span> : null}
      </div>
      {!valid ? (
        <span style={{ fontSize: 11, color: '#fca5a5' }}>Enter a hex color like #7c3aed, or leave blank for the default.</span>
      ) : (helper ? <span style={{ fontSize: 11, color: '#64748b' }}>{helper}</span> : null)}
    </div>
  );
}

/** True when a color value is acceptable to save (empty or valid hex). */
function isSavableColor(value) {
  const t = value == null ? '' : String(value).trim();
  return t === '' || isValidHexColor(t);
}

/**
 * Rounded source badge whose color comes from the managed catalog (falling back
 * to the neutral default). Used wherever a single source/feed name is shown.
 */
function SourceBadge({ index, label, style }) {
  const text = label == null ? '' : String(label);
  const badge = resolveSourceBadgeStyle(index, text);
  return (
    <span style={{ display: 'inline-flex', borderRadius: 999, padding: '2px 9px', fontSize: 12, fontWeight: 700, whiteSpace: 'nowrap', ...badge, ...style }}>
      {text || '-'}
    </span>
  );
}

const SessionContext = React.createContext({
  authState: 'loading',
  userEmail: '',
  userId: null,
  role: 'admin',
  canWrite: true,
  isAdmin: true,
  isSystemAdmin: false,
  mustChangePassword: false,
  refreshSession: async () => {}
});

function SessionProvider({ children }) {
  const [authState, setAuthState] = useState('loading');
  const [userEmail, setUserEmail] = useState('');
  const [userId, setUserId] = useState(null);
  const [role, setRole] = useState('admin');
  const [mustChangePassword, setMustChangePassword] = useState(false);
  const [isSystemAdmin, setIsSystemAdmin] = useState(false);

  const refreshSession = useCallback(async () => {
    try {
      const { data } = await api.get('/auth/me');
      const u = data?.user || {};
      const em = String(u.email || '');
      if (em) {
        setUserEmail(em);
        setUserId(u.id != null ? String(u.id) : null);
        setRole(String(u.role || 'admin'));
        setMustChangePassword(Boolean(u.mustChangePassword));
        setIsSystemAdmin(u.isSystemAdmin === true);
        setAuthState('authed');
      } else {
        setAuthState('anon');
        setMustChangePassword(false);
        setIsSystemAdmin(false);
      }
    } catch {
      setAuthState('anon');
      setUserEmail('');
      setUserId(null);
      setRole('admin');
      setMustChangePassword(false);
      setIsSystemAdmin(false);
    }
  }, []);

  useEffect(() => {
    refreshSession();
  }, [refreshSession]);

  // Genuine-activity heartbeat: only runs while authenticated, and only emits on real
  // user interaction (never on background polling), so an idle session expires server-side.
  useEffect(() => {
    if (authState !== 'authed') return undefined;
    return startSessionActivityTracking(api);
  }, [authState]);

  const canWrite = role !== 'readonly';
  const isAdmin = role === 'admin';
  const value = useMemo(
    () => ({
      authState,
      userEmail,
      userId,
      role,
      canWrite,
      isAdmin,
      isSystemAdmin,
      mustChangePassword,
      refreshSession
    }),
    [authState, userEmail, userId, role, canWrite, isAdmin, isSystemAdmin, mustChangePassword, refreshSession]
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

function useSession() {
  return useContext(SessionContext);
}

const FILE_HASH_TYPES = new Set(['md5', 'sha1', 'sha256', 'ssdeep', 'imphash', 'tlsh']);

function formatDurationMs(ms) {
  if (ms == null || !Number.isFinite(ms) || ms < 0) return '-';
  const totalSec = Math.floor(ms / 1000);
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function formatDurationSeconds(totalSec) {
  if (totalSec == null || !Number.isFinite(totalSec) || totalSec < 0) return '-';
  return formatDurationMs(totalSec * 1000);
}


function formatIntegrationJobDisplayName(jobName, integrationKey = null) {
  const byKey = {
    'et-blockrules': 'Blockrules IP import',
    'usom-trcert': 'Siber Güvenlik Başkanlığı / USOM API import',
    'urlhaus-abusech': 'Recent malicious URLs import',
    'threatfox-abusech': 'Recent IOCs import',
    'malwarebazaar-abusech': 'Recent malware samples import',
    'phishtank-opendnsrr': 'Online-valid phishing import'
  };
  const byName = {
    'hourly-import': 'Blockrules IP import',
    'usom-import': 'Siber Güvenlik Başkanlığı / USOM API import',
    'urlhaus-import': 'Recent malicious URLs import',
    'threatfox-import': 'Recent IOCs import',
    'malwarebazaar-import': 'Recent malware samples import',
    'phishtank-import': 'Online-valid phishing import',
    'feed_data_purge': 'Feed data purge'
  };
  const key = String(integrationKey || '').trim();
  if (key && byKey[key]) return byKey[key];
  const name = String(jobName || '').trim();
  if (name && byName[name]) return byName[name];
  return name || '-';
}

function integrationJobDisplayName(job) {
  return job?.display_name || formatIntegrationJobDisplayName(job?.name || job?.job_name, job?.integration_key);
}

function integrationRunModeLabel(mode) {
  if (mode === 'full_reconciliation') return 'Full reconciliation';
  if (mode === 'incremental') return 'Incremental';
  return '-';
}

function usomRunDiagnostics(run) {
  if (!run) return 'No run recorded';
  const details = run.run_details || {};
  const parts = [
    integrationRunModeLabel(run.run_mode || details.run_mode),
    String(run.status || '').toLowerCase() || 'unknown'
  ];
  const records = details.provider_records ?? run.records_processed;
  const pages = details.pages_fetched ?? details.page_count;
  if (records != null) parts.push(`${Number(records).toLocaleString()} records`);
  if (pages != null) parts.push(`${Number(pages).toLocaleString()} pages`);
  return parts.filter(Boolean).join(' · ');
}

function integrationJobReasonLabel(job) {
  return presentQueueJobReason(job, {
    formatDurationMs: (ms) => formatJobDuration(ms),
    formatUserDateTime
  });
}

function queueHealthColor(health) {
  const key = String(health || '').toLowerCase();
  if (key === 'healthy') return '#86efac';
  if (key === 'degraded') return '#fcd34d';
  if (key === 'blocked') return '#fca5a5';
  return '#94a3b8';
}

function queueHealthPanelClass(health) {
  const key = String(health || '').toLowerCase();
  if (key === 'blocked') return 'queue-health-panel queue-health-panel--blocked';
  if (key === 'degraded') return 'queue-health-panel queue-health-panel--degraded';
  if (key === 'healthy') return 'queue-health-panel queue-health-panel--healthy';
  return 'queue-health-panel';
}

const queuePageInputStyle = {
  padding: '8px 10px',
  borderRadius: 8,
  border: '1px solid #334155',
  background: '#0f172a',
  color: '#e2e8f0'
};

function queueJobStateColor(state) {
  const s = String(state || '').toLowerCase();
  if (s === 'success') return '#86efac';
  if (s === 'failed' || s === 'fail') return '#fca5a5';
  if (s === 'running') return '#fcd34d';
  if (s === 'queued') return '#93c5fd';
  return '#94a3b8';
}

function suppressionKey(iocValue, iocType) {
  return `${String(iocType || '').trim().toLowerCase()}\t${String(iocValue || '').trim().toLowerCase()}`;
}

const SUPPRESSION_IOC_TYPES = ['ip', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256'];

// Client-side best-effort detection for the manual "Add Suppression" form.
// The backend re-detects/validates; this is only a UX hint. Kept in sync with
// backend/lib/suppressionInput.js detectSuppressionType.
function detectSuppressionTypeUI(rawValue) {
  const v = String(rawValue || '').trim();
  if (!v) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return 'url';
  const core = v.split('/')[0].trim();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(core) && core.split('.').every((o) => Number(o) <= 255)) return 'ip';
  if (core.includes(':') && /^[0-9a-f:]+$/i.test(core)) return 'ipv6';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'md5';
  if (/^[a-f0-9]{40}$/i.test(v)) return 'sha1';
  if (/^[a-f0-9]{64}$/i.test(v)) return 'sha256';
  if (v.includes('/')) return 'url';
  if (/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$/i.test(v)) return 'domain';
  return null;
}

function isSuppressionActiveRow(row) {
  if (!row?.active) return false;
  if (!row?.expires_at) return true;
  const exp = Date.parse(row.expires_at);
  return Number.isFinite(exp) && exp > Date.now();
}

function expiresAtFromPreset(preset, customDate) {
  if (preset === 'never') return null;
  const now = new Date();
  if (preset === '7d') {
    const d = new Date(now);
    d.setUTCDate(d.getUTCDate() + 7);
    return d.toISOString();
  }
  if (preset === '30d') {
    const d = new Date(now);
    d.setUTCDate(d.getUTCDate() + 30);
    return d.toISOString();
  }
  if (preset === 'custom' && customDate) {
    return systemLocalInputToUtcIso(customDate);
  }
  return null;
}

function suppressionBadgeStyle(kind = 'suppressed') {
  const base = {
    display: 'inline-block',
    borderRadius: 999,
    padding: '3px 9px',
    fontSize: 11,
    fontWeight: 700,
    letterSpacing: '0.02em',
    marginLeft: 8,
    verticalAlign: 'middle',
    whiteSpace: 'nowrap'
  };
  if (kind === 'fp') {
    return { ...base, background: 'rgba(34,197,94,0.15)', color: '#86efac', border: '1px solid #166534' };
  }
  return { ...base, background: 'rgba(148,163,184,0.18)', color: '#cbd5e1', border: '1px solid #475569' };
}

function suppressionStatusBadgeStyle(status) {
  const s = String(status || '').toLowerCase();
  const base = {
    display: 'inline-block',
    borderRadius: 999,
    padding: '4px 10px',
    fontSize: 11,
    fontWeight: 700,
    textTransform: 'capitalize'
  };
  if (s === 'active') return { ...base, background: 'rgba(34,197,94,0.15)', color: '#86efac', border: '1px solid #166534' };
  if (s === 'expired') return { ...base, background: 'rgba(251,191,36,0.15)', color: '#fcd34d', border: '1px solid #854d0e' };
  if (s === 'disabled' || s === 'inactive') return { ...base, background: 'rgba(148,163,184,0.15)', color: '#94a3b8', border: '1px solid #475569' };
  return { ...base, background: 'rgba(148,163,184,0.15)', color: '#94a3b8', border: '1px solid #475569' };
}

function formatSuppressionStatusLabel(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'disabled' || s === 'inactive') return 'Disabled';
  if (s === 'active') return 'Active';
  if (s === 'expired') return 'Expired';
  return status || 'unknown';
}

function apiErrorMessage(err, fallback = 'Request failed') {
  const d = err?.response?.data;
  if (d?.error && d?.message) return String(d.message);
  if (d?.error) return String(d.error);
  if (Array.isArray(d?.errors) && d.errors.length) return d.errors.join('; ');
  if (d?.message && d?.detail) return `${d.message}: ${d.detail}`;
  return String(d?.message || err?.message || fallback);
}

function parseIocSourceDeleteError(err) {
  const status = err?.response?.status;
  const data = err?.response?.data || {};
  const message = String(data.message || '').trim();
  const errorCode = String(data.error || '').trim();
  if (status === 409) {
    if (errorCode === 'source_used_by_published_feeds') {
      return {
        blocked: true,
        mode: 'published_feeds',
        message: message || 'This source is used by Published Feeds. Remove it from those Published Feed filters before deleting.',
        published_feed_dependencies: Array.isArray(data.published_feed_dependencies) ? data.published_feed_dependencies : []
      };
    }
    return {
      blocked: true,
      mode: 'blocked',
      message: message || 'This source contains IOC records. Move them to another source before deleting.',
      published_feed_dependencies: []
    };
  }
  const raw = String(err?.message || '');
  if (!status || status >= 500 || /^request failed with status code 502/i.test(raw)) {
    return { blocked: false, mode: 'empty', message: 'Delete failed. Please check server logs.', published_feed_dependencies: [] };
  }
  return { blocked: false, mode: 'empty', message: apiErrorMessage(err, 'Delete failed'), published_feed_dependencies: [] };
}

function resolveDeleteModalMode(preview) {
  if (!preview) return 'empty';
  if (Number(preview.ioc_count || 0) > 0 || preview.blocked_reason === 'has_iocs') return 'blocked';
  if (preview.blocked_reason === 'published_feed_dependency' || (preview.published_feed_dependencies || []).length > 0) {
    return 'published_feeds';
  }
  return preview.can_delete === false ? 'empty' : 'empty';
}

function parseFeedPurgeError(err, fallback = 'Failed to start purge job. Please try again or check backend logs.') {
  const d = err?.response?.data;
  const code = String(d?.error || '').trim();
  if (code === 'confirm_name_mismatch') {
    return String(d?.message || 'Feed name confirmation does not match.');
  }
  if (code === 'purge_already_running') {
    return String(d?.message || 'A purge job is already running for this feed.');
  }
  const raw = String(d?.message || err?.message || '');
  if (err?.response?.status === 504 || /status code 504|gateway timeout|timeout of \d+ms exceeded/i.test(raw)) {
    return fallback;
  }
  if (/^request failed with status code \d+/i.test(raw)) {
    return fallback;
  }
  return apiErrorMessage(err, fallback);
}

function isApiMutationSuccess(data) {
  if (data == null) return true;
  if (data.success === false) return false;
  return data.success === true || data.ok === true;
}

const IOC_EXPIRATION_ACTION_PRESETS = {
  expire_ioc: {
    title: 'Expire IOC now',
    description: 'This IOC will be marked as expired. It will not be published/exported. Existing audit history will remain unchanged.',
    requiresReason: true,
    requiresDate: false,
    confirmLabel: 'Expire IOC',
    danger: true,
    successToast: 'IOC marked as expired'
  },
  reactivate_ioc: {
    title: 'Reactivate IOC',
    description: 'This will manually reactivate the IOC and set a new expiration policy. It may become eligible for publish/export again unless disabled or suppressed.',
    requiresReason: true,
    requiresDate: false,
    requiresExpirationPolicy: true,
    confirmLabel: 'Reactivate IOC',
    danger: false,
    successToast: 'IOC reactivated'
  },
  custom_expire_ioc: {
    title: 'Set custom expire date',
    description: 'This will set a manual expiration date for this IOC.',
    requiresReason: true,
    requiresDate: true,
    confirmLabel: 'Save expire date',
    danger: false,
    successToast: 'Custom expire date saved'
  },
  clear_ioc_override: {
    title: 'Clear manual override',
    description: 'This will remove the manual override and return this IOC to feed policy based expiration.',
    requiresReason: false,
    requiresDate: false,
    confirmLabel: 'Clear override',
    danger: false,
    successToast: 'Manual override cleared'
  },
  expire_membership: {
    title: 'Expire feed source now',
    description: 'This feed membership will be marked as expired. If no other active feed source remains, the global IOC may become expired.',
    requiresReason: true,
    requiresDate: false,
    confirmLabel: 'Expire source',
    danger: true,
    successToast: 'Feed source marked as expired'
  },
  reactivate_membership: {
    title: 'Reactivate feed source',
    description: 'This feed membership will be manually reactivated. The global IOC status will be recomputed after the change.',
    requiresReason: true,
    requiresDate: false,
    confirmLabel: 'Reactivate source',
    danger: false,
    successToast: 'Feed source reactivated'
  },
  custom_expire_membership: {
    title: 'Set custom expire date',
    description: 'This will set a manual expiration date for this feed source.',
    requiresReason: true,
    requiresDate: true,
    confirmLabel: 'Save expire date',
    danger: false,
    successToast: 'Custom expire date saved for source'
  },
  clear_membership_override: {
    title: 'Clear source override',
    description: 'This will remove the manual override and return this feed source to feed policy based expiration.',
    requiresReason: false,
    requiresDate: false,
    confirmLabel: 'Clear override',
    danger: false,
    successToast: 'Source override cleared'
  }
};

function IocExpirationActionModal({
  pending,
  reason,
  onReasonChange,
  expireAt,
  onExpireAtChange,
  expirationPolicy,
  onExpirationPolicyChange,
  expireDays,
  onExpireDaysChange,
  loading,
  error,
  onCancel,
  onConfirm,
  ui
}) {
  useEffect(() => {
    if (!pending || loading) return undefined;
    function onKeyDown(e) {
      if (e.key === 'Escape') {
        e.preventDefault();
        onCancel();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [pending, loading, onCancel]);

  if (!pending) return null;
  const inputStyle = {
    padding: '8px 10px',
    borderRadius: 6,
    border: '1px solid #475569',
    background: '#0f172a',
    color: '#e2e8f0',
    fontSize: 13,
    width: '100%',
    boxSizing: 'border-box'
  };
  const confirmStyle = ui.btn;
  const minDateTimeLocal = utcIsoToSystemLocalInput(new Date().toISOString());

  return (
    <ModalOverlay onClose={loading ? undefined : onCancel}>
      <h3 style={{ marginTop: 0, color: '#f1f5f9', fontSize: 18 }}>{pending.title}</h3>
      <p style={{ color: '#cbd5e1', fontSize: 13, lineHeight: 1.55, marginTop: 0, marginBottom: 14 }}>{pending.description}</p>
      <div style={{ display: 'grid', gap: 12 }}>
        {pending.requiresExpirationPolicy ? (
          <>
            <label style={{ display: 'grid', gap: 6 }}>
              <span style={ui.label}>Expiration policy</span>
              <select
                value={expirationPolicy}
                onChange={(e) => onExpirationPolicyChange(e.target.value)}
                disabled={loading}
                style={inputStyle}
              >
                {IOC_EXPIRE_POLICY_OPTIONS.map((o) => (
                  <option key={o.value} value={o.value}>{o.label}</option>
                ))}
              </select>
            </label>
            {expirationPolicy === 'expire_after_days' ? (
              <label style={{ display: 'grid', gap: 6 }}>
                <span style={ui.label}>Expire after days</span>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={expireDays}
                  onChange={(e) => onExpireDaysChange(e.target.value)}
                  disabled={loading}
                  style={inputStyle}
                />
              </label>
            ) : null}
            {expirationPolicy === 'custom_date' ? (
              <label style={{ display: 'grid', gap: 6 }}>
                <span style={ui.label}>Custom expire date</span>
                <input
                  type="datetime-local"
                  min={minDateTimeLocal}
                  value={expireAt}
                  onChange={(e) => onExpireAtChange(e.target.value)}
                  disabled={loading}
                  style={inputStyle}
                />
              </label>
            ) : null}
          </>
        ) : null}
        {pending.requiresDate ? (
          <label style={{ display: 'grid', gap: 6 }}>
            <span style={ui.label}>Expire date/time</span>
            <input
              type="datetime-local"
              value={expireAt}
              onChange={(e) => onExpireAtChange(e.target.value)}
              disabled={loading}
              style={inputStyle}
            />
          </label>
        ) : null}
        <label style={{ display: 'grid', gap: 6 }}>
          <span style={ui.label}>Reason{pending.requiresReason ? '' : ' (optional)'}</span>
          <textarea
            value={reason}
            onChange={(e) => onReasonChange(e.target.value)}
            disabled={loading}
            rows={3}
            placeholder={pending.requiresReason ? 'Enter reason…' : 'Optional reason…'}
            style={{ ...ui.textarea, minHeight: 72 }}
          />
        </label>
        {error ? (
          <div style={{ padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
            {error}
          </div>
        ) : null}
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
          <button type="button" style={ui.btn} onClick={onCancel} disabled={loading}>Cancel</button>
          <button type="button" style={confirmStyle} onClick={onConfirm} disabled={loading}>
            {loading ? 'Working…' : pending.confirmLabel}
          </button>
        </div>
      </div>
    </ModalOverlay>
  );
}

function auditSeverityBadgeStyle(severity) {
  const s = String(severity || 'info').toLowerCase();
  const base = { display: 'inline-block', borderRadius: 999, padding: '4px 10px', fontSize: 11, fontWeight: 700, textTransform: 'capitalize' };
  if (s === 'critical') return { ...base, background: 'rgba(239,68,68,0.18)', color: '#fca5a5', border: '1px solid #991b1b' };
  if (s === 'warning') return { ...base, background: 'rgba(251,191,36,0.15)', color: '#fcd34d', border: '1px solid #854d0e' };
  return { ...base, background: 'rgba(148,163,184,0.15)', color: '#94a3b8', border: '1px solid #475569' };
}

function auditStatusBadgeStyle(status) {
  const s = String(status || 'success').toLowerCase();
  const base = { display: 'inline-block', borderRadius: 999, padding: '4px 10px', fontSize: 11, fontWeight: 700, textTransform: 'capitalize' };
  if (s === 'failed') return { ...base, background: 'rgba(239,68,68,0.18)', color: '#fca5a5', border: '1px solid #991b1b' };
  if (s === 'partial') return { ...base, background: 'rgba(234,179,8,0.15)', color: '#fcd34d', border: '1px solid #854d0e' };
  return { ...base, background: 'rgba(34,197,94,0.15)', color: '#86efac', border: '1px solid #166534' };
}

function auditJsonBlock(value) {
  if (value == null) return '—';
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

const IOC_EXPIRATION_AUDIT_ACTIONS = new Set([
  'ioc.expired',
  'ioc.reactivated_by_user',
  'ioc.reactivated_by_match',
  'ioc_feed_membership.expired',
  'ioc_feed_membership.expired_by_user',
  'ioc_feed_membership.reactivated_by_match'
]);

const IOC_TAXONOMY_AUDIT_ACTIONS = new Set([
  'ioc.threat_classification.updated',
  'ioc.threat_classifications.updated',
  'ioc.threat_classification.suppressed',
  'ioc.threat_classification.restored',
  'ioc.threat_actor.updated',
  'ioc.threat_actors.updated',
  'ioc.threat_actor.catalog_linked',
  'ioc.threat_actor.catalog_created_and_linked',
  'ioc.malware_family.catalog_linked',
  'ioc.malware_family.catalog_created_and_linked',
  'ioc.threat_actor.direct_source_evidence_recorded',
  'ioc.malware_family.direct_source_evidence_recorded',
  'threat_classification.created',
  'threat_classification.updated',
  'threat_classification.reordered',
  'threat_classification.disabled',
  'threat_classification.enabled',
  'threat_actor.created',
  'threat_actor.updated',
  'threat_actor.disabled',
  'threat_actor.enabled',
  'tag.disabled',
  'tag.enabled'
]);

function formatExpirationPolicyLabel(policy) {
  const value = String(policy || '').trim();
  if (!value) return '—';
  if (value === 'never') return 'Never expire';
  if (value === 'expire_after_days') return 'Expire after days';
  if (value === 'custom_date') return 'Custom expire date';
  return value.replace(/_/g, ' ');
}

function auditMetadataValue(metadata, ...keys) {
  if (!metadata || typeof metadata !== 'object') return null;
  for (const key of keys) {
    const value = metadata[key];
    if (value != null && value !== '') return value;
  }
  return null;
}

function auditSnapshotValue(row, ...keys) {
  const metadata = row?.metadata;
  const fromMeta = auditMetadataValue(metadata, ...keys);
  if (fromMeta) return fromMeta;
  const before = row?.before_data;
  const after = row?.after_data;
  if (before && typeof before === 'object') {
    for (const key of keys) {
      const value = before[key];
      if (value != null && value !== '') return value;
    }
  }
  if (after && typeof after === 'object') {
    for (const key of keys) {
      const value = after[key];
      if (value != null && value !== '') return value;
    }
  }
  return null;
}

function truncateAuditText(value, max = 72) {
  const text = String(value || '').trim();
  if (!text) return '';
  if (text.length <= max) return text;
  return `${text.slice(0, max - 1)}…`;
}

function formatAuditEntityPrimary(row) {
  const subjectValue = row?.subject_ioc_value
    || auditSnapshotValue(row, 'subject_ioc_value', 'observable_value', 'original_value', 'ioc_value');
  if (subjectValue) return subjectValue;
  if (row?.entity_display) return row.entity_display;
  const value = auditSnapshotValue(row, 'ioc_value', 'observable');
  if (value) return value;
  const type = auditSnapshotValue(row, 'ioc_observable_type', 'observable_type', 'subject_ioc_type');
  if (type && row?.entity_id) return `${type} · #${row.entity_id}`;
  return row?.entity_id || '—';
}

function formatAuditEntitySubtitle(row) {
  const entityType = String(row?.entity_type || 'ioc').trim();
  const type = row?.subject_ioc_type
    || auditSnapshotValue(row, 'subject_ioc_type', 'ioc_observable_type', 'observable_type');
  const id = row?.subject_ioc_id
    || auditSnapshotValue(row, 'subject_ioc_id', 'ioc_id')
    || row?.entity_id;
  const parts = [entityType];
  if (type) parts.push(type);
  if (id) parts.push(`#${id}`);
  return parts.join(' · ');
}

function formatAuditEntityLabel(row) {
  return formatAuditEntityPrimary(row);
}

function AuditEntityCell({ row }) {
  const primaryFull = formatAuditEntityPrimary(row);
  const primary = truncateAuditText(primaryFull, 72);
  const subtitle = formatAuditEntitySubtitle(row);
  return (
    <div>
      <div title={primaryFull !== primary ? primaryFull : undefined} style={{ overflowWrap: 'anywhere' }}>{primary}</div>
      {subtitle ? <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>{subtitle}</div> : null}
    </div>
  );
}

function formatThreatClassificationLabel(value) {
  const slug = String(value || 'unknown').trim() || 'unknown';
  if (slug === 'unknown') return 'Unknown';
  return slug.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

function formatExpirationAuditReasonLabel(reason) {
  const value = String(reason || '').trim();
  if (!value) return '—';
  if (value === 'expires_at_reached') return 'Expires at reached';
  if (value === 'all_feed_memberships_expired') return 'All feed memberships expired';
  if (value === 'manual_override') return 'Manual override';
  if (value === 'correlation_match') return 'Correlation match';
  if (value.startsWith('legacy-migrated')) return value.replace(/-/g, ' ');
  return value.replace(/_/g, ' ');
}

function formatTaxonomyAuditMetadata(metadata) {
  if (!metadata || typeof metadata !== 'object') return null;
  const parts = [];
  const oldClasses = metadata.old_classifications || (metadata.old_classification != null ? [metadata.old_classification] : null);
  const newClasses = metadata.new_classifications || (metadata.new_classification != null ? [metadata.new_classification] : null);
  if (Array.isArray(oldClasses) || Array.isArray(newClasses)) {
    const oldText = Array.isArray(oldClasses) && oldClasses.length
      ? oldClasses.map((x) => formatThreatClassificationLabel(x)).join(', ')
      : 'Unknown';
    const newText = Array.isArray(newClasses) && newClasses.length
      ? newClasses.map((x) => formatThreatClassificationLabel(x)).join(', ')
      : 'Unknown';
    parts.push(`${oldText} ? ${newText}`);
  } else {
    const oldClass = auditMetadataValue(metadata, 'old_classification');
    const newClass = auditMetadataValue(metadata, 'new_classification');
    if (oldClass != null && newClass != null) {
      parts.push(`${formatThreatClassificationLabel(oldClass)} ? ${formatThreatClassificationLabel(newClass)}`);
    }
  }
  const oldActor = auditMetadataValue(metadata, 'old_threat_actor');
  const newActor = auditMetadataValue(metadata, 'new_threat_actor');
  if (oldActor != null || newActor != null) {
    parts.push(`${oldActor || 'Not selected'} ? ${newActor || 'Not selected'}`);
  }
  return parts.length ? parts.join(' · ') : null;
}

function formatAuditStatusTransition(metadata) {
  const oldStatus = auditMetadataValue(metadata, 'old_status');
  const newStatus = auditMetadataValue(metadata, 'new_status');
  if (!oldStatus && !newStatus) return '—';
  if (oldStatus && newStatus) return `${oldStatus} ? ${newStatus}`;
  return oldStatus || newStatus;
}

function AuditThreatLibrarySummary({ item }) {
  if (!isThreatLibraryAuditRow(item)) return null;
  const rows = threatLibraryDetailRows(item);
  const sample = threatLibraryOutcomeSample(item);
  if (!rows.length && !sample.rows.length) return null;
  return (
    <div style={{ border: '1px solid #334155', borderRadius: 10, padding: 12, background: '#111827' }}>
      <div style={{ fontWeight: 700, marginBottom: 10, color: '#f8fafc' }}>Threat Library operation</div>
      <div style={{ display: 'grid', gap: 8 }}>
        {rows.map(([label, value]) => (
          <div key={label} style={{ display: 'grid', gridTemplateColumns: '140px 1fr', gap: 10, fontSize: 13 }}>
            <span style={{ color: '#94a3b8' }}>{label}</span>
            <span style={{ color: '#e2e8f0', overflowWrap: 'anywhere' }}>{value}</span>
          </div>
        ))}
      </div>
      {sample.rows.length ? (
        <div style={{ marginTop: 12 }}>
          <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 6 }}>
            Per-indicator outcomes{sample.note ? ` · ${sample.note}` : ''}
          </div>
          <div style={{ maxHeight: 220, overflow: 'auto', border: '1px solid #1f2937', borderRadius: 8 }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr>
                  <th style={{ textAlign: 'left', padding: '6px 8px', color: '#94a3b8' }}>Candidate</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px', color: '#94a3b8' }}>Type</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px', color: '#94a3b8' }}>Value</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px', color: '#94a3b8' }}>Outcome</th>
                  <th style={{ textAlign: 'left', padding: '6px 8px', color: '#94a3b8' }}>IOC</th>
                </tr>
              </thead>
              <tbody>
                {sample.rows.map((r, idx) => (
                  <tr key={`${r.candidate_id ?? idx}-${idx}`} style={{ borderTop: '1px solid #1f2937' }}>
                    <td style={{ padding: '6px 8px', color: '#e2e8f0' }}>#{r.candidate_id ?? '—'}</td>
                    <td style={{ padding: '6px 8px', color: '#e2e8f0' }}>{r.type || '—'}</td>
                    <td style={{ padding: '6px 8px', color: '#e2e8f0', overflowWrap: 'anywhere' }}>{r.value || '—'}</td>
                    <td style={{ padding: '6px 8px', color: '#e2e8f0' }}>{String(r.outcome || '—').replace(/_/g, ' ')}{r.error ? ` · ${r.error}` : ''}</td>
                    <td style={{ padding: '6px 8px', color: '#e2e8f0' }}>{r.ioc_id != null ? `#${r.ioc_id}` : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function AuditExpirationSummary({ item }) {
  if (!item || !IOC_EXPIRATION_AUDIT_ACTIONS.has(String(item.action || ''))) return null;
  const metadata = item?.metadata && typeof item.metadata === 'object' ? item.metadata : {};
  const iocValue = auditSnapshotValue(item, 'ioc_value', 'observable');
  const rows = [
    ['IOC', iocValue],
    ['Type', auditSnapshotValue(item, 'ioc_observable_type', 'observable_type')],
    ['Status', formatAuditStatusTransition(metadata) || formatAuditStatusTransition(item?.before_data && item?.after_data ? { old_status: item.before_data?.status, new_status: item.after_data?.status } : null)],
    ['Reason', formatExpirationAuditReasonLabel(auditSnapshotValue(item, 'reason'))],
    ['Expiration policy', formatExpirationPolicyLabel(auditSnapshotValue(item, 'expiration_policy'))],
    ['Expire days', auditSnapshotValue(item, 'expire_days')],
    ['Policy expires at', formatAuditDate(auditSnapshotValue(item, 'policy_expires_at', 'expires_at') || item?.after_data?.expires_at)],
    ['Old expires at', formatAuditDate(auditSnapshotValue(item, 'old_expires_at') || item?.before_data?.expires_at)],
    ['Expired at', formatAuditDate(auditSnapshotValue(item, 'expired_at') || item?.after_data?.expired_at)],
    ['Feed', auditSnapshotValue(item, 'feed_name')],
    ['Membership ID', auditSnapshotValue(item, 'membership_id')],
    ['Source', auditSnapshotValue(item, 'source') || item?.source]
  ].filter(([, value]) => value && value !== '—');

  if (!rows.length) return null;

  return (
    <div style={{ border: '1px solid #334155', borderRadius: 10, padding: 12, background: '#111827' }}>
      <div style={{ fontWeight: 700, marginBottom: 10, color: '#f8fafc' }}>IOC expiration context</div>
      <div style={{ display: 'grid', gap: 8 }}>
        {rows.map(([label, value]) => (
          <div key={label} style={{ display: 'grid', gridTemplateColumns: '140px 1fr', gap: 10, fontSize: 13 }}>
            <span style={{ color: '#94a3b8' }}>{label}</span>
            <span style={{ color: '#e2e8f0', overflowWrap: 'anywhere' }}>{value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function AuditTaxonomySummary({ item }) {
  if (!item || !IOC_TAXONOMY_AUDIT_ACTIONS.has(String(item.action || ''))) return null;
  const metadata = item?.metadata && typeof item.metadata === 'object' ? item.metadata : {};
  const oldClass = auditSnapshotValue(item, 'old_classification') || metadata.old_classification;
  const newClass = auditSnapshotValue(item, 'new_classification') || metadata.new_classification;
  const oldActor = auditSnapshotValue(item, 'old_threat_actor') || metadata.old_threat_actor;
  const newActor = auditSnapshotValue(item, 'new_threat_actor') || metadata.new_threat_actor;
  const oldClasses = item?.before_data?.threat_classifications || metadata.old_classifications
    || (oldClass != null ? [oldClass] : null);
  const newClasses = item?.after_data?.threat_classifications || metadata.new_classifications
    || (newClass != null ? [newClass] : null);
  const classSummary = Array.isArray(oldClasses) || Array.isArray(newClasses)
    ? `${(Array.isArray(oldClasses) && oldClasses.length ? oldClasses.map((x) => formatThreatClassificationLabel(x)).join(', ') : 'Unknown')} → ${(Array.isArray(newClasses) && newClasses.length ? newClasses.map((x) => formatThreatClassificationLabel(x)).join(', ') : 'Unknown')}`
    : (oldClass != null && newClass != null ? `${formatThreatClassificationLabel(oldClass)} → ${formatThreatClassificationLabel(newClass)}` : null);
  const rows = [
    ['Classifications', classSummary],
    ['Threat actor', oldActor != null || newActor != null ? `${oldActor || 'Not selected'} → ${newActor || 'Not selected'}` : null],
    ['Catalog link', formatCatalogLinkAuditSummary(metadata)],
    ['IOC', auditSnapshotValue(item, 'ioc_value', 'observable')],
    ['Type', auditSnapshotValue(item, 'ioc_observable_type', 'observable_type')]
  ].filter(([, value]) => value && value !== '—');

  if (!rows.length) return null;

  return (
    <div style={{ border: '1px solid #334155', borderRadius: 10, padding: 12, background: '#111827' }}>
      <div style={{ fontWeight: 700, marginBottom: 10, color: '#f8fafc' }}>Threat taxonomy context</div>
      <div style={{ display: 'grid', gap: 8 }}>
        {rows.map(([label, value]) => (
          <div key={label} style={{ display: 'grid', gridTemplateColumns: '140px 1fr', gap: 10, fontSize: 13 }}>
            <span style={{ color: '#94a3b8' }}>{label}</span>
            <span style={{ color: '#e2e8f0', overflowWrap: 'anywhere' }}>{value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function formatAuditDate(value) {
  if (!value) return '—';
  const formatted = formatUserDateTime(value);
  return formatted === '-' ? String(value) : formatted;
}

async function fetchActiveSuppressionIndex(maxPages = 20) {
  const index = new Map();
  let page = 1;
  let total = Infinity;
  while ((page - 1) * 100 < total && page <= maxPages) {
    const { data } = await api.get('/ioc-suppressions', {
      params: { page, pageSize: 100, active: 'true', expires: 'active' }
    });
    const items = data?.items || [];
    total = Number(data?.total || 0);
    for (const item of items) {
      index.set(suppressionKey(item.ioc_value, item.ioc_type), item);
    }
    page += 1;
    if (!items.length) break;
  }
  return index;
}

async function resolveIocDetailsPublicId(iocValue, iocType) {
  const type = String(iocType || '').trim().toLowerCase();
  const rawValue = String(iocValue || '').trim();
  if (!rawValue) return null;

  const normalizedValue = (type === 'domain' || type === 'url') ? rawValue.toLowerCase() : rawValue;
  const candidates = [...new Set([rawValue, normalizedValue].filter(Boolean))];

  for (const observable of candidates) {
    try {
      const { data } = await api.get('/ioc/details/resolve', {
        params: { type: type || undefined, observable }
      });
      const publicId = String(data?.public_id || '').trim();
      if (publicId) return publicId;
    } catch (err) {
      console.warn('[ioc-details-resolve] resolve attempt failed', { observable, type, detail: err?.response?.data || err?.message });
    }
  }

  if (type) {
    try {
      const { data } = await api.get('/ioc/details/resolve', {
        params: { observable: normalizedValue }
      });
      const publicId = String(data?.public_id || '').trim();
      if (publicId) return publicId;
    } catch (err) {
      console.warn('[ioc-details-resolve] resolve without type failed', { observable: normalizedValue, detail: err?.response?.data || err?.message });
    }
  }

  if (type) {
    try {
      const q = `${type}:${normalizedValue}`;
      const { data } = await api.get('/ioc/list', { params: { q, page: 1, page_size: 10 } });
      const items = Array.isArray(data?.items) ? data.items : [];
      const match = items.find((row) =>
        suppressionKey(row.observable || row.ip, row.observable_type || 'ip') === suppressionKey(normalizedValue, type)
      ) || items.find((row) => String(row.public_id || '').trim());
      const publicId = String(match?.public_id || '').trim();
      if (publicId) return publicId;
    } catch (err) {
      console.warn('[ioc-details-resolve] list fallback failed', { type, normalizedValue, detail: err?.response?.data || err?.message });
    }
  }

  return null;
}

async function navigateToIocDetailsFromSuppression(item, navigate) {
  const iocValue = String(item?.ioc_value || '').trim();
  const iocType = String(item?.ioc_type || '').trim();
  if (!iocValue) {
    throw new Error('missing IOC value');
  }
  const publicId = await resolveIocDetailsPublicId(iocValue, iocType);
  if (publicId) {
    navigate(`/ioc/details/${encodeURIComponent(publicId)}`);
    return;
  }
  throw new Error(`no public_id for ${iocValue}`);
}

let modalScrollLockCount = 0;

function lockPageScroll() {
  modalScrollLockCount += 1;
  if (modalScrollLockCount === 1) {
    document.documentElement.classList.add('modal-scroll-lock');
    document.body.classList.add('modal-scroll-lock');
  }
}

function unlockPageScroll() {
  modalScrollLockCount = Math.max(0, modalScrollLockCount - 1);
  if (modalScrollLockCount === 0) {
    document.documentElement.classList.remove('modal-scroll-lock');
    document.body.classList.remove('modal-scroll-lock');
  }
}

function useBodyScrollLock(active) {
  useEffect(() => {
    if (!active) return undefined;
    lockPageScroll();
    return () => unlockPageScroll();
  }, [active]);
}

/**
 * Shared modal shell. Backward compatible with legacy callers that only pass
 * children (+ optional onClose). Structured callers may pass title/description/
 * footer/size. Escape, focus trap, and focus restore are always on when onClose
 * is provided. Destructive confirms should set initialFocus="cancel".
 */
function ModalOverlay({
  children,
  onClose,
  title,
  description,
  footer,
  zIndex = 1000,
  size,
  labelledBy,
  describedBy,
  initialFocusRef,
  initialFocus = 'auto',
  closeOnEsc = true,
  className = ''
}) {
  useBodyScrollLock(true);
  const dialogRef = useRef(null);
  const titleIdRef = useRef(`modal-title-${Math.random().toString(36).slice(2, 9)}`);
  const descIdRef = useRef(`modal-desc-${Math.random().toString(36).slice(2, 9)}`);
  const restoreFocusRef = useRef(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const closeOnEscRef = useRef(closeOnEsc);
  closeOnEscRef.current = closeOnEsc;
  const structured = Boolean(title || footer || description);
  const sizeClass = size ? modalSizeClass(size) : (structured ? modalSizeClass('md') : '');
  const titleId = title ? (labelledBy || titleIdRef.current) : labelledBy;
  const descriptionId = description ? (describedBy || descIdRef.current) : describedBy;
  const allowClose = canCloseModal({ onClose, closeOnEsc });

  useEffect(() => {
    restoreFocusRef.current = typeof document !== 'undefined' ? document.activeElement : null;
    const preferCancel = initialFocus === 'cancel';

    const t = window.setTimeout(() => {
      const dialog = dialogRef.current;
      const preferred = initialFocusRef?.current || null;
      const target = resolveModalInitialFocus(dialog, { preferredEl: preferred, preferCancel });
      try { target?.focus?.({ preventScroll: true }); } catch { try { target?.focus?.(); } catch { /* ignore */ } }
    }, 0);

    function onKeyDown(e) {
      if (e.key === 'Escape') {
        if (!canCloseModal({ onClose: onCloseRef.current, closeOnEsc: closeOnEscRef.current })) return;
        e.stopPropagation();
        e.preventDefault();
        onCloseRef.current?.();
        return;
      }
      trapFocusKeydown(e, dialogRef.current);
    }
    document.addEventListener('keydown', onKeyDown, true);
    return () => {
      window.clearTimeout(t);
      document.removeEventListener('keydown', onKeyDown, true);
      const prev = restoreFocusRef.current;
      if (prev && typeof prev.focus === 'function') {
        try { prev.focus({ preventScroll: true }); } catch { try { prev.focus(); } catch { /* ignore */ } }
      }
    };
  }, [initialFocus, initialFocusRef]);

  const modal = (
    <div
      className={`modal-overlay${className ? ` ${className}` : ''}`}
      role="presentation"
      onClick={allowClose ? onClose : undefined}
      style={{ zIndex }}
    >
      <div
        ref={dialogRef}
        className={[
          'modal-dialog',
          sizeClass,
          structured ? '' : 'modal-dialog--legacy'
        ].filter(Boolean).join(' ')}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId || undefined}
        aria-describedby={descriptionId || undefined}
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}
      >
        {structured ? (
          <>
            {title || description ? (
              <div className="modal-header">
                {title ? <h3 className="modal-title" id={titleId}>{title}</h3> : null}
                {description ? (
                  <p className="modal-description" id={descriptionId}>{description}</p>
                ) : null}
              </div>
            ) : null}
            <div className="modal-body">{children}</div>
            {footer ? <div className="modal-footer">{footer}</div> : null}
          </>
        ) : (
          children
        )}
      </div>
    </div>
  );

  return createPortal(modal, document.body);
}

const ReasonPromptContext = React.createContext(null);

function ReasonPromptProvider({ children }) {
  const [state, setState] = useState(null);
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const resolverRef = useRef(null);

  const requestRequiredReason = useCallback((actionLabel, options = {}) => {
    if (resolverRef.current) return Promise.resolve(null);
    return new Promise((resolve) => {
      resolverRef.current = resolve;
      setReason('');
      setError('');
      setState({
        title: options.title || actionLabel,
        description: options.description || 'Provide a reason for this action (minimum 3 characters).',
        confirmLabel: options.confirmLabel || 'Confirm'
      });
    });
  }, []);

  const close = useCallback((value) => {
    const resolve = resolverRef.current;
    resolverRef.current = null;
    setState(null);
    setReason('');
    setError('');
    if (resolve) resolve(value);
  }, []);

  const handleCancel = useCallback(() => close(null), [close]);

  const handleSubmit = useCallback(() => {
    const trimmed = String(reason || '').trim();
    if (trimmed.length < 3) {
      setError('Reason is required (minimum 3 characters).');
      return;
    }
    close(trimmed.slice(0, 4000));
  }, [reason, close]);

  const value = useMemo(() => requestRequiredReason, [requestRequiredReason]);

  const inputStyle = {
    padding: '8px 10px',
    borderRadius: 6,
    border: '1px solid #475569',
    background: '#0f172a',
    color: '#e2e8f0',
    fontSize: 13,
    width: '100%',
    boxSizing: 'border-box',
    minHeight: 72,
    resize: 'vertical'
  };

  return (
    <ReasonPromptContext.Provider value={value}>
      {children}
      {state ? (
        <ModalOverlay
          size="sm"
          title={state.title}
          description={state.description}
          onClose={handleCancel}
          initialFocusRef={undefined}
          footer={(
            <>
              <button type="button" className={buttonClassName({ variant: 'secondary' })} data-modal-cancel onClick={handleCancel}>Cancel</button>
              <button type="button" className={buttonClassName({ variant: 'primary' })} onClick={handleSubmit}>{state.confirmLabel}</button>
            </>
          )}
        >
          <label htmlFor="reason-prompt-input" style={{ display: 'grid', gap: 6 }}>
            <span style={{ color: '#94a3b8', fontSize: 13 }}>Reason</span>
            <textarea
              id="reason-prompt-input"
              value={reason}
              onChange={(e) => { setReason(e.target.value); if (error) setError(''); }}
              rows={4}
              placeholder="Enter reason…"
              style={inputStyle}
              autoFocus
            />
          </label>
          {error ? (
            <div role="alert" style={{ marginTop: 10, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
              {error}
            </div>
          ) : null}
        </ModalOverlay>
      ) : null}
    </ReasonPromptContext.Provider>
  );
}

function useReasonPrompt() {
  const ctx = useContext(ReasonPromptContext);
  if (!ctx) throw new Error('useReasonPrompt must be used within ReasonPromptProvider');
  return ctx;
}

function AppConfirmHost({ state, controller }) {
  const [reason, setReason] = useState('');
  useEffect(() => { setReason(''); }, [state.open, state.title]);
  const confirmVariant = confirmButtonVariant(state.variant);
  const reasonMin = state.reasonMin || 12;
  const reasonBlocked = state.requireReason && reason.trim().length < reasonMin;
  const footer = (
    <>
      <button
        type="button"
        className={buttonClassName({ variant: 'secondary' })}
        data-modal-cancel
        disabled={state.submitting}
        onClick={() => controller.cancel()}
      >
        {state.cancelLabel}
      </button>
      {state.informational ? null : (
        <button
          type="button"
          className={buttonClassName({ variant: confirmVariant })}
          disabled={state.submitting || reasonBlocked}
          onClick={() => { controller.confirm({ reason }).catch(() => {}); }}
        >
          {state.submitting ? 'Working…' : state.confirmLabel}
        </button>
      )}
    </>
  );
  return (
    <ModalOverlay
      size="sm"
      title={state.title}
      description={state.description}
      onClose={state.submitting ? undefined : () => controller.cancel()}
      initialFocus="cancel"
      footer={footer}
      zIndex={1200}
    >
      {state.detail ? (
        <p style={{ margin: '0 0 10px', color: '#cbd5e1', fontSize: 13, lineHeight: 1.5, whiteSpace: 'pre-wrap' }}>
          {state.detail}
        </p>
      ) : null}
      {state.requireReason ? (
        <label style={{ display: 'grid', gap: 6, marginBottom: 8 }}>
          <span style={{ color: '#94a3b8', fontSize: 13 }}>Reason (required, min {reasonMin} characters)</span>
          <textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={4}
            placeholder="Why this exact observable is attacker infrastructure"
            style={{
              padding: '8px 10px',
              borderRadius: 6,
              border: '1px solid #475569',
              background: '#0f172a',
              color: '#e2e8f0',
              fontSize: 13,
              width: '100%',
              boxSizing: 'border-box',
              minHeight: 72,
              resize: 'vertical'
            }}
          />
        </label>
      ) : null}
      {state.error ? (
        <div
          role="alert"
          style={{ marginTop: 4, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}
        >
          {state.error}
        </div>
      ) : null}
    </ModalOverlay>
  );
}

function AppConfirmProvider({ children }) {
  const [state, setState] = useState({ ...APP_CONFIRM_INITIAL });
  const controllerRef = useRef(null);
  if (!controllerRef.current) {
    controllerRef.current = createAppConfirmController(setState);
  }
  const requestConfirm = useCallback((options) => controllerRef.current.request(options), []);
  return (
    <AppConfirmContext.Provider value={requestConfirm}>
      {children}
      {state.open ? <AppConfirmHost state={state} controller={controllerRef.current} /> : null}
    </AppConfirmContext.Provider>
  );
}

function AppFeedbackHost({ items, onDismiss }) {
  useEffect(() => {
    const timers = items
      .filter((it) => it.autoDismissMs != null && Number(it.autoDismissMs) > 0)
      .map((it) => window.setTimeout(() => onDismiss(it.id), Number(it.autoDismissMs)));
    return () => { timers.forEach((t) => window.clearTimeout(t)); };
  }, [items, onDismiss]);

  if (!items.length) return null;
  return (
    <div className="app-feedback-stack" aria-live="polite">
      {items.map((it) => (
        <div
          key={it.id}
          className={`app-feedback app-feedback--${it.tone}`}
          role={feedbackRoleForTone(it.tone)}
        >
          <span className="app-feedback-text">{it.message}</span>
          <button
            type="button"
            className={buttonClassName({ variant: 'ghost', size: 'sm', className: 'app-feedback-dismiss' })}
            aria-label="Dismiss"
            onClick={() => onDismiss(it.id)}
          >
            ×
          </button>
        </div>
      ))}
    </div>
  );
}

function AppFeedbackProvider({ children }) {
  const [items, setItems] = useState([]);
  const controllerRef = useRef(null);
  if (!controllerRef.current) {
    controllerRef.current = createAppFeedbackController(setItems);
  }
  const api = useMemo(() => ({
    push: (opts) => controllerRef.current.push(opts),
    dismiss: (id) => controllerRef.current.dismiss(id),
    clear: () => controllerRef.current.clear(),
    success: (message, autoDismissMs) => controllerRef.current.success(message, autoDismissMs),
    error: (message) => controllerRef.current.error(message),
    warning: (message, autoDismissMs) => controllerRef.current.warning(message, autoDismissMs),
    info: (message, autoDismissMs) => controllerRef.current.info(message, autoDismissMs)
  }), []);
  const onDismiss = useCallback((id) => controllerRef.current.dismiss(id), []);
  return (
    <AppFeedbackContext.Provider value={api}>
      {children}
      <AppFeedbackHost items={items} onDismiss={onDismiss} />
    </AppFeedbackContext.Provider>
  );
}

function EmptyState({ title, description, ctaLabel, canWrite, onCta }) {
  const model = buildEmptyStateModel({ title, description, ctaLabel, canWrite });
  return (
    <div className="app-empty-state">
      <div className="app-empty-title">{model.title}</div>
      {model.description ? <div className="app-empty-desc">{model.description}</div> : null}
      {model.showCta ? (
        <button type="button" className={buttonClassName({ variant: 'primary' })} onClick={onCta}>
          {model.ctaLabel}
        </button>
      ) : null}
    </div>
  );
}

// Shared Watchlist star toggle. Fixed dimensions so toggling ★/☆ never shifts
// layout; amber when active, muted otherwise; disabled + dimmed while a mutation
// is in flight (prevents accidental request spam).
function WatchlistStarButton({ watchlisted, pending, onToggle, size = 'row' }) {
  const model = buildWatchlistStarModel({ watchlisted, pending });
  const box = size === 'lg' ? 34 : 28;
  const glyphSize = size === 'lg' ? 20 : 16;
  return (
    <button
      type="button"
      onClick={onToggle}
      disabled={model.disabled}
      title={model.title}
      aria-label={model.ariaLabel}
      aria-pressed={model.ariaPressed}
      style={{
        width: box,
        height: box,
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'transparent',
        border: 'none',
        borderRadius: 6,
        padding: 0,
        lineHeight: 1,
        cursor: model.disabled ? 'default' : 'pointer',
        color: model.active ? '#f59e0b' : '#94a3b8',
        opacity: model.busy ? 0.55 : 1
      }}
    >
      <span aria-hidden="true" style={{ fontSize: glyphSize, lineHeight: 1 }}>{model.glyph}</span>
    </button>
  );
}

// Shared visual for a clickable IOC value: looks exactly like the underlined
// blue link IOC tables have always used.
const IOC_LINK_STYLE = {
  color: '#93c5fd',
  textDecoration: 'underline',
  cursor: 'pointer',
  font: 'inherit',
  background: 'transparent',
  wordBreak: 'inherit',
  overflowWrap: 'inherit'
};

/**
 * Semantic link to an IOC detail page.
 *
 * Renders a real react-router <Link> (a proper <a href>), so the browser handles
 * middle-click, Ctrl/Cmd+click, right-click "Open in new tab" and keyboard
 * activation natively — no onClick+navigate, no window.open, no mouse-button
 * sniffing. When no public id is available we fall back to plain text (the old
 * onClick button silently did nothing in that case).
 */
function IocLink({ publicId, children, style, ...rest }) {
  const href = iocDetailHref(publicId);
  const mergedStyle = style ? { ...IOC_LINK_STYLE, ...style } : IOC_LINK_STYLE;
  if (!href) {
    return (
      <span style={{ ...mergedStyle, color: '#e2e8f0', textDecoration: 'none', cursor: 'default' }}>
        {children}
      </span>
    );
  }
  return (
    <Link to={href} style={mergedStyle} {...rest}>
      {children}
    </Link>
  );
}

const SAVED_VIEW_STORAGE = {
  detectionEvents: 'demo.savedViews.detectionEvents',
  incidents: 'demo.savedViews.incidents'
};

function loadSavedViews(storageKey) {
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function persistSavedViews(storageKey, views) {
  try {
    localStorage.setItem(storageKey, JSON.stringify(views.slice(0, 20)));
  } catch {
    /* ignore quota errors */
  }
}

function BulkActionConfirmModal({
  open,
  title,
  description,
  confirmLabel,
  loading,
  error,
  reason,
  onReasonChange,
  onCancel,
  onConfirm,
  extraContent = null,
  requireReason = true,
  confirmDisabled = false
}) {
  if (!open) return null;
  const reasonBlocked = requireReason && String(reason || '').trim().length < 3;
  return (
    <ModalOverlay onClose={loading ? undefined : onCancel}>
      <h3 style={{ marginTop: 0, color: '#f1f5f9', fontSize: 18 }}>{title}</h3>
      <p style={{ color: '#cbd5e1', fontSize: 13, lineHeight: 1.55, marginTop: 0, marginBottom: 14 }}>{description}</p>
      {extraContent}
      {requireReason ? (
        <label style={{ display: 'grid', gap: 6 }}>
          <span style={{ color: '#94a3b8', fontSize: 13 }}>Reason (required, min 3 characters)</span>
          <textarea
            value={reason}
            onChange={(e) => onReasonChange(e.target.value)}
            rows={4}
            placeholder="Enter reason…"
            style={{
              padding: '8px 10px',
              borderRadius: 6,
              border: '1px solid #475569',
              background: '#0f172a',
              color: '#e2e8f0',
              fontSize: 13,
              width: '100%',
              boxSizing: 'border-box',
              minHeight: 72,
              resize: 'vertical'
            }}
            autoFocus
          />
        </label>
      ) : null}
      {error ? (
        <div style={{ marginTop: 10, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
          {error}
        </div>
      ) : null}
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 14 }}>
        <button type="button" onClick={onCancel} disabled={loading}>Cancel</button>
        <button type="button" onClick={onConfirm} disabled={loading || reasonBlocked || confirmDisabled}>{loading ? 'Working…' : confirmLabel}</button>
      </div>
    </ModalOverlay>
  );
}

function normalizeEventContext(event) {
  const sourceType = String(event?.source_type || '').toLowerCase();
  const parserSource = String(event?.parser_source || '').toLowerCase();
  const match = event?.match_context || {};
  const lab = String(event?.context_label || '');
  const v2famEarly = String(event?.v2_context?.event_family || '').toLowerCase();
  if (lab === 'DNS' && v2famEarly === 'proxy') return 'Proxy';

  if (event?.context_label) return String(event.context_label);
  if (event?.inferred_context) return String(event.inferred_context);

  const labelFromFamily = (fam) => {
    const f = String(fam || '').toLowerCase();
    if (f === 'proxy') return 'Proxy';
    if (f === 'dns') return 'DNS';
    if (f === 'firewall') return 'Firewall';
    if (f === 'waf') return 'WAF';
    if (f === 'endpoint') return 'Endpoint';
    return '';
  };
  const topFam = labelFromFamily(event?.event_family);
  if (topFam) return topFam;
  const v2Fam = labelFromFamily(event?.v2_context?.event_family);
  if (v2Fam) return v2Fam;

  const v2Control = String(event?.control_point || event?.v2_context?.control_point || '').toLowerCase();
  if (v2Control === 'proxy') return 'Proxy';
  if (v2Control === 'dns_resolver' || v2Control === 'dns') return 'DNS';
  if (v2Control === 'firewall') return 'Firewall';

  const norm = event?.normalized_event_json || {};

  const proxySource = /(proxy|web|url)/i.test(sourceType) || /(proxy|squid|web|url|http)/i.test(parserSource);
  const proxyFields = [norm?.url, norm?.http_host, norm?.request_url, norm?.method, norm?.status_code, match?.url, match?.http_host, match?.request_url]
    .some((v) => String(v || '').trim() !== '');
  if (proxySource || proxyFields) return 'Proxy';

  const dnsParser = /(dns|microsoft_dns|bind_dns|dns_debug|microsoft_dns_debug|dns_kv)/i.test(parserSource);
  const dnsSource = sourceType === 'dns';
  const dnsFields = [match?.ioc_query, match?.query_type, match?.response_ip, norm?.query, norm?.dns_query, norm?.domain_query]
    .some((v) => String(v || '').trim() !== '');
  if (dnsParser || dnsSource || dnsFields) return 'DNS';

  const firewallSource = /(firewall|traffic)/i.test(sourceType) || /(fortigate|firewall|traffic|paloalto|pan-os|checkpoint|netflow)/i.test(parserSource);
  const trafficFields = [match?.srcip, match?.dstip, match?.dstport, match?.proto, match?.action, norm?.src_ip, norm?.dst_ip, norm?.destination_port]
    .some((v) => String(v || '').trim() !== '');
  if (firewallSource || trafficFields) return 'Firewall';

  if (sourceType === 'waf' || /(waf|f5|asm|modsecurity|nginx-waf)/i.test(parserSource)) return 'WAF';
  if (sourceType === 'endpoint' || /(endpoint|edr|xdr|sysmon)/i.test(parserSource)) return 'Endpoint';

  const tokens = [
    event?.type,
    event?.log_type,
    event?.parser_type,
    event?.source_type,
    event?.context,
    event?.v2_context?.event_family,
    event?.v2_context?.control_point,
    event?.v2_context?.scenario_type
  ]
    .map((v) => String(v || '').toLowerCase())
    .filter(Boolean)
    .join(' ');

  if (/(proxy|url|http|webproxy|secure web gateway|swg)/i.test(tokens)) return 'Proxy';
  if (/(^|\s)dns(\s|$)|resolver|query_type|resolved_ip/i.test(tokens)) return 'DNS';
  if (/(waf|f5|asm|application firewall|modsecurity|nginx-waf)/i.test(tokens)) return 'WAF';
  if (/(endpoint|edr|xdr|process|file[_\s-]?event|sysmon)/i.test(tokens)) return 'Endpoint';
  if (/(firewall|traffic|fortigate|forti|paloalto|pan-os|checkpoint|netflow|forward)/i.test(tokens)) return 'Firewall';

  if ((sourceType === 'generic' || sourceType === '') && (parserSource === 'unknown' || parserSource === '')) return 'Generic';
  return 'Generic';
}

function LoginPage() {
  const navigate = useNavigate();
  const { refreshSession } = useSession();
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // Surface an involuntary-logout reason (idle / absolute timeout) set by the API layer.
  useEffect(() => {
    try {
      const msg = window.sessionStorage.getItem(SESSION_EXPIRED_STORAGE_KEY);
      if (msg) {
        setNotice(msg);
        window.sessionStorage.removeItem(SESSION_EXPIRED_STORAGE_KEY);
      }
    } catch {
      /* storage unavailable: no banner */
    }
  }, []);

  // First-run routing: a fresh install (no administrator yet) or an existing install missing
  // a system timezone must go to the Setup Wizard rather than the login form. Backend-driven —
  // /api/auth/me is allowlisted pre-setup and would otherwise leave the visitor stuck here.
  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const { data } = await api.get('/setup/status');
        if (!mounted) return;
        if (data?.admin_setup_required || data?.timezone_configuration_required) {
          navigate('/setup', { replace: true });
        }
      } catch {
        /* status unavailable: stay on login */
      }
    })();
    return () => { mounted = false; };
  }, [navigate]);

  async function onSubmit(e) {
    e.preventDefault();
    setError('');
    const form = new FormData(e.currentTarget);
    const email = String(form.get('email') || '').trim();
    const password = String(form.get('password') || '');

    if (!email || !password) {
      setError('Enter your username and password to continue.');
      return;
    }

    setSubmitting(true);
    try {
      const { data } = await api.post('/auth/login', { email, password });
      localStorage.removeItem('demo_timezone');
      await refreshSession();
      navigate(postLoginDestination(data?.user), { replace: true });
    } catch (err) {
      const msg = err?.response?.data?.message || 'Invalid email or password';
      setError(msg);
      setSubmitting(false);
    }
  }

  return (
    <div className="login-shell">
      <main className="auth">
        <div className="top-brand">
          <img src={talonHoundLogo} alt="TalonHound" draggable={false} />
          <span className="wm">Talon<span className="hound">Hound</span></span>
        </div>

        <div className="card">
          <h1>Sign in</h1>

          {notice ? <div className="msg" role="status">{notice}</div> : null}

          <form onSubmit={onSubmit} noValidate>
            <div className="field">
              <label htmlFor="login-user">Username or email</label>
              <input id="login-user" name="email" type="text" autoComplete="username" required />
            </div>

            <div className="field">
              <label htmlFor="login-pass">Password</label>
              <input id="login-pass" name="password" type="password" autoComplete="current-password" required />
            </div>

            <button className={`btn${submitting ? ' loading' : ''}`} type="submit" disabled={submitting}>
              {submitting ? 'Signing in…' : 'Sign in'}
            </button>
            {error ? <div className="msg err" role="alert">{error}</div> : null}
          </form>
        </div>

        <p className="foot">TalonHound Console</p>
      </main>

      <aside className="brand">
        <svg className="texture" viewBox="0 0 1200 900" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
          <circle className="dash" cx="980" cy="180" r="150" />
          <circle className="dash" cx="1060" cy="620" r="230" />
          <circle cx="850" cy="430" r="60" />
          <circle className="dash" cx="220" cy="760" r="180" />
          <rect className="dash" x="640" y="330" width="760" height="140" rx="70" />
          <line className="dash" x1="80" y1="140" x2="420" y2="140" />
          <line className="dash" x1="760" y1="810" x2="1150" y2="810" />
        </svg>

        <div className="brand-inner">
          <img className="wolf" src={talonHoundLogo} alt="" draggable={false} />
          <div className="wordmark">Talon<span className="hound">Hound</span></div>
          <p className="tagline">Track adversaries across your network before they reach what matters.</p>
        </div>
      </aside>
    </div>
  );
}

function AppShell({ children }) {
  const navigate = useNavigate();
  const location = useLocation();
  const { userEmail, role, canWrite, isAdmin, refreshSession } = useSession();
  const [timezone, setTimezone] = useState(getSystemTimezone());
  const [isMobileNavOpen, setIsMobileNavOpen] = useState(false);

  useEffect(() => {
    setIsMobileNavOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    let mounted = true;
    async function loadSystemTz() {
      try {
        const { data } = await api.get('/system/timezone');
        if (!mounted) return;
        if (data?.system_timezone) {
          setSystemTimezoneCache(data.system_timezone);
          setTimezone(data.system_timezone);
        }
      } catch {
        /* setup gate / auth will redirect as needed */
      }
    }
    loadSystemTz();
    const onTz = () => setTimezone(getSystemTimezone());
    window.addEventListener(TIMEZONE_CHANGED_EVENT, onTz);
    return () => {
      mounted = false;
      window.removeEventListener(TIMEZONE_CHANGED_EVENT, onTz);
    };
  }, []);

  async function logout() {
    try {
      await api.post('/auth/logout');
    } catch {
      /* still leave app */
    }
    await refreshSession();
    navigate('/login');
  }

  const isActive = (path) => location.pathname === path;
  const isAdminSettingsActive = isActive('/administration')
    && !isActive('/administration/users')
    && !isActive('/administration/api-keys')
    && !isActive('/administration/audit-logs')
    && !isActive('/administration/enrichment-providers')
    && !isActive('/administration/backup-restore')
    && !isActive('/administration/tags')
    && !isActive('/administration/threat-classifications')
    && !isActive('/administration/threat-actors')
    && !isActive('/administration/malware-families')
    && !isActive('/administration/ioc-sources');

  const navLinkClass = (active) => `sidebar-nav-link${active ? ' is-active' : ''}`;
  const roleLabel = formatSidebarRoleLabel(role);
  const initials = userInitialsFromEmail(userEmail);
  const displayName = userEmail || 'user';

  return (
    <div className="app-shell" style={{ width: '100%', fontFamily: 'sans-serif', display: 'flex', gap: 'var(--th-shell-gap)', alignItems: 'stretch', padding: 'var(--th-shell-pad)', boxSizing: 'border-box' }}>
      <div className="mobile-topbar">
        <button
          type="button"
          className="mobile-menu-btn"
          onClick={() => setIsMobileNavOpen((v) => !v)}
          aria-label={isMobileNavOpen ? 'Close navigation' : 'Open navigation'}
          aria-expanded={isMobileNavOpen}
          aria-controls="app-sidebar"
        >
          {NavIcons.menu}
        </button>
        <span className="mobile-topbar-title">TalonHound</span>
        <span className="mobile-topbar-user">{userEmail ? userEmail.split('@')[0] : 'user'}</span>
      </div>
      {isMobileNavOpen && <div className="mobile-backdrop" onClick={() => setIsMobileNavOpen(false)} />}
      <aside id="app-sidebar" className={`sidebar${isMobileNavOpen ? ' sidebar--open' : ''}`} style={{ flex: '0 0 var(--th-sidebar-width)', border: '1px solid #334155', borderRadius: 10, padding: 0, background: '#0f172a', overflow: 'hidden', display: 'flex', flexDirection: 'column', minHeight: 0 }}>
        <div className="mobile-sidebar-close">
          <button type="button" onClick={() => setIsMobileNavOpen(false)} aria-label="Close navigation">{NavIcons.close}</button>
        </div>

        <div className="sidebar-brand">
          <img
            src={talonHoundLogo}
            alt="TalonHound"
            className="sidebar-brand-logo"
            draggable={false}
          />
        </div>

        <div className="sidebar-user-panel" title={displayName}>
          <div className="sidebar-user-avatar" aria-hidden="true">{initials}</div>
          <div className="sidebar-user-meta">
            <div className="sidebar-user-email">{displayName}</div>
            <div className="sidebar-user-role">{roleLabel}</div>
          </div>
          <span className="sidebar-user-chevron" aria-hidden="true">▾</span>
        </div>

        <nav className="sidebar-nav">
          <div className="sidebar-nav-section">
            <div className="sidebar-nav-section-label">Operations</div>
            <Link to="/overview" className={navLinkClass(isActive('/overview'))}>{NavIcons.overview}<span>Overview</span></Link>
            <Link to="/ioc" className={navLinkClass(isActive('/ioc'))}>{NavIcons.iocList}<span>IOC List</span></Link>
            {canWrite ? (
              <Link to="/ioc/new" className={navLinkClass(isActive('/ioc/new'))}>{NavIcons.addIoc}<span>Add IOC</span></Link>
            ) : (
              <span className="sidebar-nav-link is-disabled" title="Read-only role">{NavIcons.addIoc}<span>Add IOC</span></span>
            )}
            <Link to="/watchlist" className={navLinkClass(isActive('/watchlist'))}>{NavIcons.watchlist}<span>Watchlist</span></Link>
            <Link to="/operations/ioc-suppressions" className={navLinkClass(location.pathname.startsWith('/operations/ioc-suppressions'))}>{NavIcons.suppressions}<span>IOC Suppressions</span></Link>
            <Link to="/action-center" className={navLinkClass(location.pathname.startsWith('/action-center'))}>{NavIcons.actionCenter}<span>Action Center</span></Link>
          </div>

          <div className="sidebar-nav-section">
            <div className="sidebar-nav-section-label">Threat Intelligence</div>
            <Link to="/threat-intelligence/threat-library" className={navLinkClass(location.pathname.startsWith('/threat-intelligence/threat-library'))}>{NavIcons.threatLibrary}<span>Threat Library</span></Link>
            <Link to="/threat-intelligence/feeds" className={navLinkClass(isActive('/threat-intelligence/feeds') || isActive('/threat-intelligence'))}>{NavIcons.feeds}<span>Feeds</span></Link>
            <Link to="/threat-intelligence/custom-threat-feeds" className={navLinkClass(isActive('/threat-intelligence/custom-threat-feeds'))}>{NavIcons.customFeeds}<span>Custom Threat Feeds</span></Link>
            <Link to="/threat-intelligence/published-feeds" className={navLinkClass(isActive('/threat-intelligence/published-feeds'))}>{NavIcons.publishedFeeds}<span>Published Feeds</span></Link>
            {isAdmin ? <Link to="/administration/ioc-sources" className={navLinkClass(isActive('/administration/ioc-sources'))}>{NavIcons.iocSources}<span>IOC Sources</span></Link> : null}
            {isAdmin ? <Link to="/administration/threat-actors" className={navLinkClass(isActive('/administration/threat-actors') || location.pathname.startsWith('/threat-intelligence/threat-actors'))}>{NavIcons.threatActors}<span>Threat Actors</span></Link> : null}
            <Link to="/administration/malware-families" className={navLinkClass(isActive('/administration/malware-families') || location.pathname.startsWith('/threat-intelligence/malware-families'))}>{NavIcons.malwareFamilies}<span>Malware Families</span></Link>
            {isAdmin ? <Link to="/administration/threat-classifications" className={navLinkClass(isActive('/administration/threat-classifications'))}>{NavIcons.classifications}<span>Threat Classifications</span></Link> : null}
            <Link to="/administration/tags" className={navLinkClass(isActive('/administration/tags'))}>{NavIcons.tags}<span>Tags</span></Link>
            <Link to="/administration/enrichment-providers" className={navLinkClass(isActive('/administration/enrichment-providers'))}>{NavIcons.enrichmentProviders}<span>Enrichment Providers</span></Link>
            <Link to="/administration/enrichment-usage" className={navLinkClass(isActive('/administration/enrichment-usage'))}>{NavIcons.enrichmentUsage}<span>Enrichment Usage</span></Link>
          </div>

          <div className="sidebar-nav-section">
            <div className="sidebar-nav-section-label">Administration</div>
            {isAdmin ? <Link to="/administration/users" className={navLinkClass(isActive('/administration/users'))}>{NavIcons.users}<span>Users</span></Link> : null}
            <Link to="/administration/api-keys" className={navLinkClass(isActive('/administration/api-keys'))}>{NavIcons.apiKeys}<span>API Keys</span></Link>
            <Link to="/administration/audit-logs" className={navLinkClass(isActive('/administration/audit-logs'))}>{NavIcons.auditLogs}<span>Audit Logs</span></Link>
          </div>

          <div className="sidebar-nav-section">
            <div className="sidebar-nav-section-label">System</div>
            <Link to="/system/health" className={navLinkClass(isActive('/system/health'))}>{NavIcons.health}<span>Health</span></Link>
            <Link to="/administration" className={navLinkClass(isAdminSettingsActive)}>{NavIcons.settings}<span>Settings</span></Link>
            <Link to="/threat-intelligence/queue" className={navLinkClass(isActive('/threat-intelligence/queue'))}>{NavIcons.jobQueue}<span>Job Queue Status</span></Link>
            {isAdmin ? <Link to="/administration/backup-restore" className={navLinkClass(isActive('/administration/backup-restore'))}>{NavIcons.backupRestore}<span>Backup &amp; Restore</span></Link> : null}
          </div>
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-timezone">Timezone: <b>{timezone}</b></div>
          <button type="button" className="sidebar-logout-btn" onClick={logout} aria-label="Logout">
            <span aria-hidden="true" style={{ display: 'inline-flex', width: 16, height: 16 }}>
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
                <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
                <path d="M16 17l5-5-5-5" />
                <path d="M21 12H9" />
              </svg>
            </span>
            Logout
          </button>
        </div>
      </aside>

      <main className="main-content" style={{ flex: 1, minWidth: 0, minHeight: 0, overflowY: 'auto' }}>
        {children}
      </main>
    </div>
  );
}

const FEED_SCHEDULE_OPTIONS = [
  { cron: '*/5 * * * *', label: 'Every 5 min' },
  { cron: '*/15 * * * *', label: 'Every 15 min' },
  { cron: '*/30 * * * *', label: 'Every 30 min' },
  { cron: '0 * * * *', label: 'Every hour' },
  { cron: '0 0 * * *', label: 'Every day' },
  { cron: 'run_once', label: 'Run once' }
];

const RUN_ONCE_SCHEDULE_HELPER = 'Run once feeds are not executed by the recurring scheduler. Use Run now to execute them manually.';

const FEED_METRIC_TOOLTIPS = {
  processed: FEED_RESULT_METRIC_TOOLTIPS.checked,
  inserted: FEED_RESULT_METRIC_TOOLTIPS.new,
  unchanged: FEED_RESULT_METRIC_TOOLTIPS.unchanged,
  reactivated: FEED_RESULT_METRIC_TOOLTIPS.reactivated,
  removed: FEED_RESULT_METRIC_TOOLTIPS.expired,
  duplicate: 'Deprecated alias of Unchanged.',
  updated: FEED_RESULT_METRIC_TOOLTIPS.updated,
  skipped: FEED_RESULT_METRIC_TOOLTIPS.filtered,
  suppressed: FEED_RESULT_METRIC_TOOLTIPS.suppressed,
  failed: FEED_RESULT_METRIC_TOOLTIPS.failed
};

function feedMetricsHintPresentation(hint) {
  const map = {
    legacy_metrics: { label: 'Legacy metrics', color: '#fcd34d', title: 'Import breakdown unavailable until the feed runs again with granular metrics.' },
    no_delta: { label: 'No changes', color: '#94a3b8', title: 'Last run checked records but did not insert or update IOCs — normal when feed content is unchanged.' },
    high_skipped: { label: 'High filtered', color: '#fdba74', title: 'Most records were filtered (unsupported or outside importer scope). Informational only.' },
    high_failed: { label: 'High failed', color: '#fca5a5', title: 'A significant share of records failed to import.' },
    partial_fetch: { label: 'Partial fetch', color: '#fcd34d', title: 'Provider returned a truncated or partial result; some pages may be missing.' }
  };
  return map[hint] || { label: hint, color: '#94a3b8', title: hint };
}

function feedStatePresentation(enabled) {
  if (enabled) {
    return { label: 'Enabled', color: '#86efac', bg: 'rgba(20,83,45,0.25)', border: '#166534' };
  }
  return { label: 'Disabled', color: '#94a3b8', bg: 'rgba(100,116,139,0.18)', border: '#475569' };
}

function iocStatusBadge(status) {
  const s = String(status || 'active').toLowerCase();
  const map = {
    active: { label: 'Active', color: '#86efac', bg: 'rgba(20,83,45,0.25)', border: '#166534' },
    expired: { label: 'Expired', color: '#fcd34d', bg: 'rgba(120,53,15,0.25)', border: '#854d0e' },
    purged: { label: 'Purged', color: '#fca5a5', bg: 'rgba(127,29,29,0.25)', border: '#991b1b' },
    removed: { label: 'Removed', color: '#94a3b8', bg: 'rgba(100,116,139,0.18)', border: '#475569' },
    disabled: { label: 'Disabled', color: '#94a3b8', bg: 'rgba(100,116,139,0.18)', border: '#475569' },
    inactive: { label: 'Inactive', color: '#94a3b8', bg: 'rgba(100,116,139,0.18)', border: '#475569' },
    suppressed: { label: 'Suppressed', color: '#93c5fd', bg: 'rgba(30,58,138,0.25)', border: '#1d4ed8' },
    false_positive: { label: 'False Positive', color: '#86efac', bg: 'rgba(20,83,45,0.25)', border: '#166534' },
    fp: { label: 'False Positive', color: '#86efac', bg: 'rgba(20,83,45,0.25)', border: '#166534' }
  };
  const hit = map[s] || map.active;
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '3px 10px', borderRadius: 999, fontSize: 11, fontWeight: 700, color: hit.color, background: hit.bg, border: `1px solid ${hit.border}`, whiteSpace: 'nowrap' }}>
      <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: 999, background: hit.color, flexShrink: 0 }} />
      {hit.label}
    </span>
  );
}

function iocSourceStatusBadge(source) {
  if (!source) return iocStatusBadge('active');
  const status = source.purged_at ? 'purged' : String(source.status || 'active').toLowerCase();
  return iocStatusBadge(status);
}

function iocSourceTypeLabel(source) {
  if (!source) return 'Source';
  return source.source_type === 'manual' ? 'Manual source' : 'Feed';
}

function FeedHealthModal({ title, children, onClose, actions }) {
  return (
    <ModalOverlay onClose={onClose} title={title} footer={actions}>
      {children}
    </ModalOverlay>
  );
}

function FeedActiveConfirmModal({ feed, mode, loading, error, onCancel, onConfirm }) {
  const enable = mode === 'enable';
  return (
    <FeedHealthModal
      title={enable ? 'Enable feed?' : 'Disable feed?'}
      onClose={loading ? undefined : onCancel}
      actions={(
        <>
          <button type="button" className={buttonClassName({ variant: 'secondary' })} onClick={onCancel} disabled={loading} data-modal-cancel>Cancel</button>
          <button
            type="button"
            className={buttonClassName({ variant: enable ? 'primary' : 'dangerSolid' })}
            onClick={onConfirm}
            disabled={loading}
          >
            {loading ? (enable ? 'Enabling...' : 'Disabling...') : (enable ? 'Enable Feed' : 'Disable Feed')}
          </button>
        </>
      )}
    >
      <p style={{ margin: '0 0 12px', color: '#94a3b8', fontSize: 13, lineHeight: 1.55 }}>
        {enable
          ? 'Enabling this feed will allow scheduled imports to run again for this threat feed.'
          : 'Disabling this feed will stop scheduled imports for this threat feed. Existing IOCs, incidents, and historical evidence will not be deleted, but new IOC updates from this source will stop until the feed is enabled again.'}
      </p>
      <div style={{ fontSize: 13, color: '#cbd5e1' }}>
        <span style={{ color: '#94a3b8' }}>Feed: </span>
        <strong>{feed?.name || feed?.key}</strong>
      </div>
      {error ? (
        <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
          {error}
        </div>
      ) : null}
    </FeedHealthModal>
  );
}

const URLHAUS_FEED_KEY = 'urlhaus-abusech';
const MALWAREBAZAAR_FEED_KEY = 'malwarebazaar-abusech';
const THREATFOX_FEED_KEY = 'threatfox-abusech';
const ALIENVAULT_OTX_FEED_KEY = 'alienvault-otx';

const AUTH_KEY_FEED_CONFIG = {
  [URLHAUS_FEED_KEY]: {
    title: 'URLHaus Auth-Key',
    placeholder: 'Enter URLHaus Auth-Key',
    helpText: 'Required for URLHaus file exports. Do not include it in the URL.',
    saveSuccess: 'URLHaus Auth-Key saved.',
    saveError: 'Failed to save URLHaus Auth-Key',
    supportsTest: true
  },
  [MALWAREBAZAAR_FEED_KEY]: {
    title: 'MalwareBazaar Auth-Key',
    placeholder: 'Enter MalwareBazaar Auth-Key',
    helpText: 'Required for MalwareBazaar file exports. Do not include it in the URL.',
    saveSuccess: 'MalwareBazaar Auth-Key saved.',
    saveError: 'Failed to save MalwareBazaar Auth-Key',
    supportsTest: true
  },
  [THREATFOX_FEED_KEY]: {
    title: 'ThreatFox Auth-Key',
    placeholder: 'Enter ThreatFox Auth-Key',
    helpText: 'Required for ThreatFox recent IOC API (get_iocs). Default lookback is 3 days (1–7).',
    saveSuccess: 'ThreatFox Auth-Key saved.',
    saveError: 'Failed to save ThreatFox Auth-Key',
    supportsTest: true,
    supportsRecentDays: true
  },
  [ALIENVAULT_OTX_FEED_KEY]: {
    title: 'AlienVault OTX API Key',
    placeholder: 'Enter OTX API Key',
    helpText: 'Required for the OTX DirectConnect API. Imports IOCs from your subscribed pulses (X-OTX-API-KEY). Find it under your OTX account settings.',
    saveSuccess: 'AlienVault OTX API Key saved.',
    saveError: 'Failed to save AlienVault OTX API Key',
    supportsTest: true
  }
};

function feedSupportsAuthKey(feedKey) {
  return Boolean(AUTH_KEY_FEED_CONFIG[feedKey]);
}

function FeedSettingsModal({
  feed,
  feedUpdateMode,
  draftCron,
  onDraftChange,
  draftExpiration,
  onExpirationChange,
  draftConfidence,
  onConfidenceChange,
  savingConfidence,
  confidenceError,
  confidenceSuccess,
  onSaveConfidence,
  draftColor,
  onColorChange,
  savingColor,
  colorError,
  colorSuccess,
  onSaveColor,
  draftAuthKey,
  onAuthKeyChange,
  maskedAuthKey,
  authKeyConfigured,
  draftRecentDays,
  onRecentDaysChange,
  testingCredentials,
  credentialsTestMessage,
  credentialsTestOk,
  onTestCredentials,
  savingSchedule,
  savingExpiration,
  savingCredentials,
  credentialsError,
  credentialsSuccess,
  error,
  expirationError,
  expirationSuccess,
  expirationRefreshWarn,
  onClose,
  onRequestActiveChange,
  onSaveSchedule,
  onSaveExpiration,
  onSaveCredentials,
  onOpenPurge,
  onArchive,
  onRestore,
  onRunFullReconciliation,
  runningFullReconciliation,
  purgeActive,
  canWrite
}) {
  const isActive = feed?.active !== false;
  const isArchived = Boolean(feed?.archived_at);
  const isBuiltIn = String(feed?.feed_kind || 'built_in') !== 'custom';
  const state = isArchived
    ? { label: 'Archived', color: '#cbd5e1', bg: 'rgba(100,116,139,0.18)', border: '#64748b' }
    : feedStatePresentation(isActive);
  const currentCron = feed?.schedule || '0 * * * *';
  const scheduleUnchanged = draftCron === currentCron;
  const exp = draftExpiration || defaultExpirationDraft();
  const showTtl = expirationShowsTtlDays(exp);
  const showGrace = expirationShowsGraceDays(exp);
  const expirationHint = expirationPolicyModeHint(exp.expiration_mode, feedUpdateMode);

  const settingsBusy = savingSchedule || savingExpiration || savingConfidence || savingCredentials || testingCredentials || savingColor;

  return (
    <FeedHealthModal
      title="Feed settings"
      onClose={formModalOnClose({ busy: settingsBusy, onClose })}
      actions={(
        <button
          type="button"
          onClick={onClose}
          disabled={settingsBusy}
          data-modal-cancel
        >
          Close
        </button>
      )}
    >
      <div style={{ display: 'grid', gap: 16, fontSize: 13 }}>
        <div>
          <div style={{ color: '#94a3b8', marginBottom: 4 }}>Feed</div>
          <strong style={{ color: '#e2e8f0' }}>{feed?.name || feed?.key}</strong>
        </div>

        {feed?.source_url ? (
          <label style={{ display: 'grid', gap: 6 }}>
            <span style={{ color: '#94a3b8' }}>Source endpoint</span>
            <input
              type="url"
              value={feed.source_url}
              readOnly
              aria-label="Source endpoint"
              style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#0f172a', color: '#cbd5e1', fontSize: 12, cursor: 'not-allowed' }}
            />
          </label>
        ) : null}

        <div>
          <div style={{ color: '#94a3b8', marginBottom: 6 }}>Current state</div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 999, fontSize: 11, fontWeight: 700, color: state.color, background: state.bg, border: `1px solid ${state.border}` }}>
              {state.label}
            </span>
            {(() => {
              const health = feedHealthPresentation(feed);
              return (
                <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 999, fontSize: 11, fontWeight: 700, color: health.color, background: health.bg, border: `1px solid ${health.border}` }}>
                  {health.label}
                </span>
              );
            })()}
            {canWrite ? (
              <button
                type="button"
                className={buttonClassName({ size: 'compact' })}
                onClick={onRequestActiveChange}
                disabled={isArchived}
              >
                {isActive ? 'Disable feed' : 'Enable feed'}
              </button>
            ) : null}
          </div>
          <div style={{ marginTop: 10, color: '#94a3b8', fontSize: 12, lineHeight: 1.5 }}>
            Schedule: <span style={{ color: '#cbd5e1' }}>{formatFeedScheduleLabel(feed?.schedule)}</span>
            <span style={{ color: '#475569' }}> · </span>
            Confidence: <span style={{ color: '#cbd5e1' }}>{feedConfidencePresentation(feed?.default_confidence).label}</span>
            <span style={{ color: '#475569' }}> · </span>
            Expiration: <span style={{ color: '#cbd5e1' }}>{feed?.expiration_summary ?? 'Disabled'}</span>
          </div>
        </div>

        {(() => {
          const result = resolveFeedLastResult(feed);
          const view = presentFeedLastResult(result, { healthState: resolveLastResultHealthState(feed) });
          if (result.status === 'never' && !result.checked) return null;
          return (
            <div style={{ borderTop: '1px solid #1e293b', paddingTop: 14 }}>
              <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 10, textTransform: 'uppercase', letterSpacing: '0.04em' }}>Last result</div>
              <div style={{ display: 'grid', gap: 6, color: '#cbd5e1', fontSize: 12, lineHeight: 1.5 }}>
                <div style={{ color: FEED_RESULT_TONE_COLORS[view.primaryTone] || '#cbd5e1', fontWeight: 650 }}>{view.primary}</div>
                <div title={FEED_RESULT_METRIC_TOOLTIPS.checked}>Checked: {Number(result.checked || 0).toLocaleString()}</div>
                <div title={FEED_RESULT_METRIC_TOOLTIPS.new}>New: {Number(result.new || 0).toLocaleString()}</div>
                <div title={FEED_RESULT_METRIC_TOOLTIPS.updated}>Updated: {Number(result.updated || 0).toLocaleString()}</div>
                <div title={FEED_RESULT_METRIC_TOOLTIPS.unchanged}>Unchanged: {Number(result.unchanged || 0).toLocaleString()}</div>
                <div title={FEED_RESULT_METRIC_TOOLTIPS.filtered}>Filtered: {Number(result.filtered || 0).toLocaleString()}</div>
                <div title={FEED_RESULT_METRIC_TOOLTIPS.rejected}>Failed/Rejected: {Number(result.failed || result.rejected || 0).toLocaleString()}</div>
                {result.expired > 0 ? <div title={FEED_RESULT_METRIC_TOOLTIPS.expired}>Removed: {Number(result.expired).toLocaleString()}</div> : null}
                {result.suppressed > 0 ? <div title={FEED_RESULT_METRIC_TOOLTIPS.suppressed}>Suppressed: {Number(result.suppressed).toLocaleString()}</div> : null}
                {result.started_at ? <div>Started at: {formatUserDateTime(result.started_at)}</div> : null}
                {result.finished_at ? <div>Finished at: {formatUserDateTime(result.finished_at)}</div> : null}
                {result.message && /legacy skipped/i.test(String(result.message)) ? (
                  <div style={{ color: '#94a3b8' }} title="Older runs stored existing/no-op rows in skipped; shown as Unchanged.">
                    Legacy skipped / unchanged fallback
                  </div>
                ) : null}
                {result.message && result.status === 'failed' ? <div style={{ color: '#fca5a5' }}>{result.message}</div> : null}
              </div>
            </div>
          );
        })()}

        <div style={{ borderTop: '1px solid #1e293b', paddingTop: 14 }}>
          <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 10, textTransform: 'uppercase', letterSpacing: '0.04em' }}>Default confidence</div>
          <div style={{ display: 'grid', gap: 10 }}>
            <div style={{ color: '#94a3b8', fontSize: 12, lineHeight: 1.55 }}>
              Changing feed confidence updates the default confidence for this feed. IOC records that inherit confidence from this feed will use the new value automatically. Explicit feed-entry confidence and manual analyst overrides are not changed. No bulk rewrite will be performed.
            </div>
            <label style={{ display: 'grid', gap: 6 }}>
              <span style={{ color: '#94a3b8' }}>Default confidence</span>
              <select
                value={draftConfidence || ''}
                onChange={(e) => onConfidenceChange(e.target.value)}
                disabled={!canWrite || savingConfidence}
                style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#111827', color: '#e2e8f0', fontSize: 13 }}
              >
                <option value="">Unknown / —</option>
                {CONFIDENCE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </label>
            {confidenceError ? <div style={{ color: '#fca5a5', fontSize: 12 }}>{confidenceError}</div> : null}
            {confidenceSuccess ? <div style={{ color: '#86efac', fontSize: 12 }}>{confidenceSuccess}</div> : null}
            {canWrite ? (
              <button type="button" onClick={onSaveConfidence} disabled={savingConfidence || !draftConfidence}>
                {savingConfidence ? 'Saving...' : 'Save Default Confidence'}
              </button>
            ) : null}
          </div>
        </div>

        <div style={{ borderTop: '1px solid #1e293b', paddingTop: 14 }}>
          <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 10, textTransform: 'uppercase', letterSpacing: '0.04em' }}>Schedule</div>
          <div style={{ display: 'grid', gap: 10 }}>
            <div>
              <span style={{ color: '#94a3b8' }}>Current schedule: </span>
              <strong style={{ color: '#e2e8f0' }}>{formatFeedScheduleLabel(feed?.schedule)}</strong>
            </div>
            <label style={{ display: 'grid', gap: 6 }}>
              <span style={{ color: '#94a3b8' }}>New schedule</span>
              <select
                value={draftCron}
                onChange={(e) => onDraftChange(e.target.value)}
                disabled={!canWrite || savingSchedule}
                style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#111827', color: '#e2e8f0', fontSize: 13 }}
              >
                {FEED_SCHEDULE_OPTIONS.map((opt) => (
                  <option key={opt.cron} value={opt.cron}>{opt.label}</option>
                ))}
              </select>
            </label>
            <FeedRunOnceScheduleHint cron={draftCron} />
            {canWrite ? (
              <button type="button" onClick={onSaveSchedule} disabled={savingSchedule || scheduleUnchanged}>
                {savingSchedule ? 'Saving...' : 'Save Schedule'}
              </button>
            ) : null}
          </div>
        </div>

        <div style={{ borderTop: '1px solid #1e293b', paddingTop: 14 }}>
          <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 10, textTransform: 'uppercase', letterSpacing: '0.04em' }}>Badge Color</div>
          <div style={{ display: 'grid', gap: 8 }}>
            <SourceColorField
              value={draftColor || ''}
              onChange={onColorChange}
              previewLabel={feed?.name || 'Feed'}
              disabled={!canWrite || savingColor}
              label=""
              helper="Leave blank to use the default badge color."
            />
            {colorError ? <span style={{ color: '#fca5a5', fontSize: 12 }}>{colorError}</span> : null}
            {colorSuccess ? <span style={{ color: '#86efac', fontSize: 12 }}>{colorSuccess}</span> : null}
            {canWrite ? (
              <button type="button" onClick={onSaveColor} disabled={savingColor || !isSavableColor(draftColor)} style={{ justifySelf: 'start' }}>
                {savingColor ? 'Saving...' : 'Save Color'}
              </button>
            ) : null}
          </div>
        </div>

        {feed?.key === 'usom-trcert' ? (
          <div style={{ borderTop: '1px solid #1e293b', paddingTop: 14 }}>
            <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 10, textTransform: 'uppercase', letterSpacing: '0.04em' }}>USOM Reconciliation</div>
            <div style={{ display: 'grid', gap: 8, color: '#cbd5e1', fontSize: 12, lineHeight: 1.5 }}>
              <div><b>Incremental:</b> {usomRunDiagnostics(feed.last_incremental_run)}</div>
              <div><b>Last incremental success:</b> {formatUserDateTime(feed.last_incremental_success_at)}</div>
              <div><b>Full:</b> {usomRunDiagnostics(feed.last_full_reconciliation_run)}</div>
              <div><b>Last full sync:</b> {formatUserDateTime(feed.last_full_reconciliation_success_at)}</div>
              <div><b>Next full sync:</b> {formatUserDateTime(feed.next_full_reconciliation_run_at)}</div>
              {feed.reconciliation_warning ? (
                <div style={{ color: feed.reconciliation_health_state === 'degraded' ? '#fca5a5' : '#fcd34d' }}>
                  {feed.reconciliation_warning}
                </div>
              ) : null}
              {canWrite ? (
                <button
                  type="button"
                  onClick={onRunFullReconciliation}
                  disabled={!isActive || isArchived || purgeActive || runningFullReconciliation}
                  style={{ justifySelf: 'start' }}
                >
                  {runningFullReconciliation ? 'Queueing...' : 'Run Full Reconciliation'}
                </button>
              ) : null}
            </div>
          </div>
        ) : null}

        {feedSupportsAuthKey(feed?.key) ? (
          <div style={{ borderTop: '1px solid #1e293b', paddingTop: 14 }}>
            <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 10, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              {AUTH_KEY_FEED_CONFIG[feed.key]?.title || 'Auth-Key'}
            </div>
            <div style={{ display: 'grid', gap: 10 }}>
              <label style={{ display: 'grid', gap: 6 }}>
                <span style={{ color: '#94a3b8' }}>Auth Key</span>
                <input
                  type="password"
                  value={draftAuthKey}
                  onChange={(e) => onAuthKeyChange(e.target.value)}
                  disabled={!canWrite || savingCredentials}
                  placeholder={AUTH_KEY_FEED_CONFIG[feed.key]?.placeholder || 'Enter Auth-Key'}
                  autoComplete="off"
                  style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#111827', color: '#e2e8f0', fontSize: 13 }}
                />
              </label>
              <div style={{ color: '#94a3b8', fontSize: 12, lineHeight: 1.5 }}>
                {AUTH_KEY_FEED_CONFIG[feed.key]?.helpText || 'Required for file exports. Do not include it in the URL.'}
              </div>
              {maskedAuthKey ? (
                <div style={{ color: '#94a3b8', fontSize: 12 }}>Current key: {maskedAuthKey}</div>
              ) : authKeyConfigured ? (
                <div style={{ color: '#94a3b8', fontSize: 12 }}>Auth key is configured.</div>
              ) : null}
              {AUTH_KEY_FEED_CONFIG[feed.key]?.supportsRecentDays ? (
                <label style={{ display: 'grid', gap: 6 }}>
                  <span style={{ color: '#94a3b8' }}>Recent days (1–7)</span>
                  <input
                    type="number"
                    min={1}
                    max={7}
                    value={draftRecentDays}
                    onChange={(e) => onRecentDaysChange(e.target.value)}
                    disabled={!canWrite || savingCredentials}
                    style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#111827', color: '#e2e8f0', fontSize: 13, maxWidth: 120 }}
                  />
                </label>
              ) : null}
              {canWrite ? (
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button type="button" onClick={onSaveCredentials} disabled={savingCredentials || !draftAuthKey}>
                    {savingCredentials ? 'Saving...' : 'Save Auth Key'}
                  </button>
                  {AUTH_KEY_FEED_CONFIG[feed.key]?.supportsTest ? (
                    <button
                      type="button"
                      onClick={onTestCredentials}
                      disabled={testingCredentials || savingCredentials || (!draftAuthKey && !authKeyConfigured)}
                      style={{ padding: '6px 12px', borderRadius: 6, border: '1px solid #475569', background: '#1f2937', color: '#e2e8f0' }}
                    >
                      {testingCredentials ? 'Testing...' : 'Test Connection'}
                    </button>
                  ) : null}
                </div>
              ) : null}
              {credentialsTestMessage ? (
                <div style={{
                  marginTop: 4,
                  padding: '8px 10px',
                  borderRadius: 8,
                  border: credentialsTestOk ? '1px solid #166534' : '1px solid #7f1d1d',
                  color: credentialsTestOk ? '#86efac' : '#fca5a5',
                  background: credentialsTestOk ? 'rgba(20,83,45,0.2)' : 'rgba(127,29,29,0.2)',
                  fontSize: 13
                }}>
                  {credentialsTestMessage}
                </div>
              ) : null}
            </div>
            {credentialsSuccess ? (
              <div style={{ marginTop: 10, padding: '8px 10px', borderRadius: 8, border: '1px solid #166534', color: '#86efac', background: 'rgba(20,83,45,0.2)', fontSize: 13 }}>
                {credentialsSuccess}
              </div>
            ) : null}
            {credentialsError ? (
              <div style={{ marginTop: 10, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
                {credentialsError}
              </div>
            ) : null}
          </div>
        ) : null}

        <div style={{ borderTop: '1px solid #1e293b', paddingTop: 14 }}>
          <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 10, textTransform: 'uppercase', letterSpacing: '0.04em' }}>Expiration Policy</div>
          <div style={{ color: '#94a3b8', fontSize: 12, marginBottom: 10 }}>
            Expired IOCs are kept in database but excluded from publish/export.
          </div>
          <div style={{ display: 'grid', gap: 10 }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <input
                type="checkbox"
                checked={exp.enabled}
                disabled={!canWrite || savingExpiration}
                onChange={(e) => onExpirationChange({ ...exp, enabled: e.target.checked })}
              />
              <span style={{ color: '#e2e8f0' }}>Enable expiration</span>
            </label>
            <label style={{ display: 'grid', gap: 6 }}>
              <span style={{ color: '#94a3b8' }}>Mode</span>
              <select
                value={exp.expiration_mode}
                disabled={!canWrite || savingExpiration || !exp.enabled}
                onChange={(e) => onExpirationChange({ ...exp, expiration_mode: e.target.value })}
                style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#111827', color: '#e2e8f0', fontSize: 13 }}
              >
                {EXPIRATION_MODE_OPTIONS.map((opt) => (
                  <option
                    key={opt.id}
                    value={opt.id}
                    disabled={expirationModeOptionDisabled(opt.id, feedUpdateMode)}
                  >
                    {opt.label}
                  </option>
                ))}
              </select>
              {expirationHint ? (
                <span style={{ color: '#64748b', fontSize: 11, lineHeight: 1.5 }}>{expirationHint}</span>
              ) : null}
            </label>
            {showTtl ? (
              <label style={{ display: 'grid', gap: 6 }}>
                <span style={{ color: '#94a3b8' }}>TTL days</span>
                <input
                  type="number"
                  min={1}
                  value={exp.ttl_days}
                  disabled={!canWrite || savingExpiration}
                  onChange={(e) => onExpirationChange({ ...exp, ttl_days: e.target.value })}
                  style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#111827', color: '#e2e8f0', fontSize: 13 }}
                />
              </label>
            ) : null}
            {showGrace ? (
              <label style={{ display: 'grid', gap: 6 }}>
                <span style={{ color: '#94a3b8' }}>Grace days</span>
                <input
                  type="number"
                  min={1}
                  value={exp.grace_days}
                  disabled={!canWrite || savingExpiration}
                  onChange={(e) => onExpirationChange({ ...exp, grace_days: e.target.value })}
                  style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#111827', color: '#e2e8f0', fontSize: 13 }}
                />
              </label>
            ) : null}
            <div style={{ padding: 10, borderRadius: 8, border: '1px solid #334155', background: '#0b1220', color: '#94a3b8', fontSize: 12, lineHeight: 1.5 }}>
              When IOC expires:
              <ul style={{ margin: '8px 0 0', paddingLeft: 18 }}>
                <li>It will not be published/exported</li>
                <li>It will remain in database with status=expired</li>
              </ul>
            </div>

            <div style={{ borderTop: '1px solid #1e293b', paddingTop: 12, marginTop: 2 }}>
              <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.04em' }}>IOC Type Overrides</div>
              <div style={{ color: '#94a3b8', fontSize: 12, marginBottom: 10, lineHeight: 1.5 }}>
                IOC type overrides take precedence over the feed default expiration policy.
              </div>
              <div style={{ display: 'grid', gap: 10 }}>
                {EXPIRATION_TYPE_OVERRIDE_TYPES.map((t) => {
                  const ovr = (exp.type_overrides && exp.type_overrides[t.id]) || { mode: 'inherit', ttl_days: '' };
                  const isFixed = ovr.mode === 'fixed_ttl';
                  const setOverride = (patch) => onExpirationChange({
                    ...exp,
                    type_overrides: {
                      ...(exp.type_overrides || {}),
                      [t.id]: { ...ovr, ...patch }
                    }
                  });
                  return (
                    <div key={t.id} style={{ display: 'grid', gridTemplateColumns: '70px 1fr 110px', gap: 8, alignItems: 'center' }}>
                      <span style={{ color: '#e2e8f0' }}>{t.label}</span>
                      <select
                        value={ovr.mode}
                        disabled={!canWrite || savingExpiration}
                        onChange={(e) => setOverride({ mode: e.target.value })}
                        style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#111827', color: '#e2e8f0', fontSize: 13 }}
                      >
                        {EXPIRATION_TYPE_OVERRIDE_MODES.map((m) => (
                          <option key={m.id} value={m.id}>{m.label}</option>
                        ))}
                      </select>
                      <input
                        type="number"
                        min={1}
                        required={isFixed}
                        placeholder="TTL days"
                        value={isFixed ? ovr.ttl_days : ''}
                        disabled={!canWrite || savingExpiration || !isFixed}
                        onChange={(e) => setOverride({ ttl_days: e.target.value })}
                        style={{ padding: '6px 8px', borderRadius: 6, border: '1px solid #475569', background: '#111827', color: '#e2e8f0', fontSize: 13, opacity: isFixed ? 1 : 0.5 }}
                      />
                    </div>
                  );
                })}
              </div>
              <div style={{ marginTop: 10, padding: 10, borderRadius: 8, border: '1px solid #334155', background: '#0b1220', color: '#cbd5e1', fontSize: 12, lineHeight: 1.6 }}>
                {EXPIRATION_TYPE_OVERRIDE_TYPES.map((t) => (
                  <div key={t.id}>{formatTypeOverridePreview(t.label, (exp.type_overrides || {})[t.id], exp)}</div>
                ))}
              </div>
            </div>

            {canWrite ? (
              <button type="button" onClick={onSaveExpiration} disabled={savingExpiration}>
                {savingExpiration ? 'Saving...' : 'Save Expiration Policy'}
              </button>
            ) : null}
          </div>
        </div>

        {canWrite ? (
          <div style={{ borderTop: '1px solid #7f1d1d', paddingTop: 14 }}>
            <div style={{ color: '#fca5a5', fontSize: 11, fontWeight: 700, marginBottom: 10, textTransform: 'uppercase', letterSpacing: '0.04em' }}>Feed data actions</div>
            <div style={{ color: '#94a3b8', fontSize: 12, lineHeight: 1.55, marginBottom: 10 }}>
              Remove active IOC memberships imported from this feed.
            </div>
            {!isArchived ? (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                <button
                  type="button"
                  className={buttonClassName({ size: 'compact' })}
                  onClick={onOpenPurge}
                  disabled={purgeActive}
                  title={purgeActive ? 'A purge job is already running for this feed.' : undefined}
                >
                  Purge feed data
                </button>
                {!isBuiltIn ? (
                  <button
                    type="button"
                    className={buttonClassName({ size: 'compact' })}
                    onClick={onArchive}
                    disabled={purgeActive}
                    title={purgeActive ? 'Wait for the purge job to finish before archiving.' : undefined}
                  >
                    Archive feed
                  </button>
                ) : null}
              </div>
            ) : (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {!isBuiltIn ? (
                  <button
                    type="button"
                    className={buttonClassName({ size: 'compact' })}
                    onClick={onRestore}
                  >
                    Restore feed
                  </button>
                ) : (
                  <span style={{ color: '#94a3b8', fontSize: 12 }}>This archived built-in feed cannot be restored from this screen.</span>
                )}
              </div>
            )}
          </div>
        ) : null}
      </div>
      {error ? (
        <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
          {error}
        </div>
      ) : null}
      {expirationSuccess ? (
        <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #166534', color: '#86efac', background: 'rgba(20,83,45,0.2)', fontSize: 13 }}>
          {expirationSuccess}
        </div>
      ) : null}
      {expirationRefreshWarn ? (
        <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #854d0e', color: '#fcd34d', background: 'rgba(120,53,15,0.2)', fontSize: 13 }}>
          {expirationRefreshWarn}
        </div>
      ) : null}
      {expirationError ? (
        <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
          {expirationError}
        </div>
      ) : null}
    </FeedHealthModal>
  );
}

function feedHealthPresentation(feed) {
  const state = String(feed?.health_state || '').toLowerCase();
  const runtime = String(feed?.runtime_state || '').toLowerCase();
  if (state === 'disabled') return { label: 'Disabled', color: '#94a3b8', bg: 'rgba(100,116,139,0.18)', border: '#475569' };
  if (state === 'failed') return { label: 'Failed', color: '#fca5a5', bg: 'rgba(127,29,29,0.25)', border: '#7f1d1d' };
  if (state === 'degraded') return { label: 'Degraded', color: '#fca5a5', bg: 'rgba(127,29,29,0.25)', border: '#7f1d1d' };
  if (state === 'warning') return { label: 'Warning', color: '#fcd34d', bg: 'rgba(120,53,15,0.25)', border: '#854d0e' };
  if (state === 'never') return { label: 'Never run', color: '#94a3b8', bg: 'rgba(100,116,139,0.18)', border: '#475569' };
  if (state === 'success') {
    if (runtime === 'running') return { label: 'Healthy', color: '#86efac', bg: 'rgba(20,83,45,0.25)', border: '#166534', runtimeLabel: 'Running' };
    if (runtime === 'queued') return { label: 'Healthy', color: '#86efac', bg: 'rgba(20,83,45,0.25)', border: '#166534', runtimeLabel: 'Queued' };
    return { label: 'Healthy', color: '#86efac', bg: 'rgba(20,83,45,0.25)', border: '#166534' };
  }
  return { label: 'Unknown', color: '#94a3b8', bg: 'rgba(100,116,139,0.18)', border: '#475569' };
}

function feedConfidencePresentation(defaultConfidence) {
  const value = String(defaultConfidence || '').trim().toLowerCase();
  if (!value || !['low', 'medium', 'high'].includes(value)) {
    return { label: '—', color: '#94a3b8', bg: 'rgba(100,116,139,0.18)', border: '#475569' };
  }
  const badge = confidenceBadgeStyle(value);
  return {
    label: confidenceLabel(value),
    color: badge.color,
    bg: badge.bg,
    border: badge.border
  };
}

function formatFeedScheduleLabel(cron) {
  const map = {
    '*/5 * * * *': 'Every 5 min',
    '*/15 * * * *': 'Every 15 min',
    '*/30 * * * *': 'Every 30 min',
    '0 * * * *': 'Every hour',
    '0 0 * * *': 'Every day',
    run_once: 'Run once'
  };
  return map[String(cron || '').trim()] || String(cron || '-');
}

function FeedRunOnceScheduleHint({ cron }) {
  if (String(cron || '').trim() !== 'run_once') return null;
  return (
    <div style={{ color: '#64748b', fontSize: 11, lineHeight: 1.45, marginTop: 4 }}>
      {RUN_ONCE_SCHEDULE_HELPER}
    </div>
  );
}

function truncateFeedError(text, max = 48) {
  const raw = String(text || '').trim();
  if (!raw) return '';
  if (raw.length <= max) return raw;
  return `${raw.slice(0, max - 1)}…`;
}

function formatFeedClock(value) {
  if (!value) return '-';
  const raw = formatUserDateTime(value);
  if (!raw || raw === '-') return '-';
  // en-GB → DD/MM/YYYY, HH:MM:SS — show HH:MM for compact table cells.
  const parts = String(raw).split(',').map((p) => p.trim());
  if (parts.length >= 2) {
    const time = parts[1].slice(0, 5);
    return time || parts[1];
  }
  return raw;
}

function formatFeedLastRunCell(feed) {
  if (feed?.key === 'usom-trcert') {
    const at = feed.last_incremental_success_at || feed.last_success_at || feed.last_finished_at;
    return {
      primary: `Incremental · ${formatFeedClock(at)}`,
      title: [
        `Last incremental: ${formatUserDateTime(feed.last_incremental_success_at)}`,
        `Last full sync: ${formatUserDateTime(feed.last_full_reconciliation_success_at)}`,
        feed.next_full_reconciliation_run_at ? `Next full sync: ${formatUserDateTime(feed.next_full_reconciliation_run_at)}` : null
      ].filter(Boolean).join('\n')
    };
  }
  const at = feed?.last_success_at
    || (['success', 'skipped', 'skipped_unchanged'].includes(String(feed?.last_status || feed?.status || '').toLowerCase())
      ? feed?.last_finished_at
      : null);
  return {
    primary: formatUserDateTime(at),
    title: at ? formatUserDateTime(at) : 'No successful run'
  };
}

function formatFeedNextRunCell(feed, canRunNow) {
  if (!canRunNow) return { primary: '-', title: '' };
  if (feed?.key === 'usom-trcert') {
    const at = feed.next_incremental_run_at || feed.next_run_at;
    return {
      primary: `Incremental · ${formatFeedClock(at)}`,
      title: [
        `Next incremental: ${formatUserDateTime(at)}`,
        `Next full sync: ${formatUserDateTime(feed.next_full_reconciliation_run_at)}`
      ].join('\n')
    };
  }
  return {
    primary: formatUserDateTime(feed?.next_run_at),
    title: formatUserDateTime(feed?.next_run_at)
  };
}

function LastRunMetricsCell({ feed }) {
  const result = resolveFeedLastResult(feed);
  const view = presentFeedLastResult(result, { healthState: resolveLastResultHealthState(feed) });
  const primaryColor = FEED_RESULT_TONE_COLORS[view.primaryTone] || FEED_RESULT_TONE_COLORS.neutral;

  return (
    <div style={{ maxWidth: 280 }} title={view.title}>
      <div style={{ color: primaryColor, fontSize: 12, fontWeight: 650, lineHeight: 1.35, whiteSpace: 'normal' }}>
        {view.primary}
      </div>
    </div>
  );
}

function FeedPurgePreviewSummary({ preview, loading }) {
  if (loading) {
    return (
      <div style={{ marginTop: 12, padding: 12, borderRadius: 8, border: '1px solid #334155', background: '#0b1220', fontSize: 13, color: '#94a3b8' }}>
        Loading impact summary…
      </div>
    );
  }
  if (!preview) return null;

  const feedState = preview.feed_archived
    ? 'Archived'
    : (preview.feed_enabled ? 'Enabled' : 'Disabled');
  const reimportLabel = preview.reimport_possible ? 'Yes' : 'No';

  return (
    <div style={{ marginTop: 12, padding: 12, borderRadius: 8, border: '1px solid #334155', background: '#0b1220', fontSize: 13, lineHeight: 1.55 }}>
      <div style={{ fontWeight: 700, color: '#e2e8f0', marginBottom: 10 }}>Before purging, here is what will be affected:</div>
      <div style={{ color: '#cbd5e1' }}>Active memberships to purge: <b>{preview.active_memberships ?? 0}</b></div>
      <div style={{ color: '#cbd5e1' }}>IOCs that will become expired/removed: <b>{preview.iocs_only_from_this_feed ?? 0}</b></div>
      <div style={{ color: '#cbd5e1' }}>IOCs that will stay active because of other sources: <b>{preview.iocs_shared_with_other_sources ?? 0}</b></div>
      <div style={{ color: '#94a3b8', marginTop: 8 }}>Feed state: {feedState}</div>
      <div style={{ color: '#94a3b8' }}>Re-import possible: {reimportLabel}</div>
      {preview.feed_enabled && !preview.feed_archived ? (
        <div style={{ marginTop: 10, padding: '8px 10px', borderRadius: 8, border: '1px solid #854d0e', color: '#fcd34d', background: 'rgba(120,53,15,0.2)', fontSize: 12, lineHeight: 1.5 }}>
          Warning: This feed is currently enabled. Future scheduled runs may re-import purged IOCs. Disable the feed first if you want this purge to remain permanent.
        </div>
      ) : null}
    </div>
  );
}

function FeedPurgeModal({ feed, open, onClose, onCompleted }) {
  const [confirmName, setConfirmName] = useState('');
  const [confirmDirty, setConfirmDirty] = useState(false);
  const [attemptedPurge, setAttemptedPurge] = useState(false);
  const [preview, setPreview] = useState(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [purging, setPurging] = useState(false);
  const [error, setError] = useState('');

  useBodyScrollLock(open && Boolean(feed?.key));

  useEffect(() => {
    if (!open || !feed?.key) {
      setConfirmName('');
      setConfirmDirty(false);
      setAttemptedPurge(false);
      setPreview(null);
      setError('');
      setLoadingPreview(false);
      setPurging(false);
      return undefined;
    }

    let cancelled = false;
    setConfirmName('');
    setConfirmDirty(false);
    setAttemptedPurge(false);
    setPreview(null);
    setError('');
    setPurging(false);
    setLoadingPreview(true);

    (async () => {
      try {
        const { data } = await api.get(`/integrations/${encodeURIComponent(feed.key)}/purge-preview`);
        if (!cancelled) setPreview(data);
      } catch (err) {
        if (!cancelled) {
          setError(apiErrorMessage(err, 'Failed to load purge preview'));
          setPreview(null);
        }
      } finally {
        if (!cancelled) setLoadingPreview(false);
      }
    })();

    return () => { cancelled = true; };
  }, [open, feed?.key]);

  useEffect(() => {
    if (!open || purging) return undefined;
    function onKeyDown(e) {
      if (e.key === 'Escape') onClose();
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [open, purging, onClose]);

  if (!open || !feed) return null;

  const trimmedConfirm = String(confirmName || '').trim();
  const expectedName = String(feed.name || '').trim();
  const nameMatches = trimmedConfirm === expectedName;
  const showNameMismatch = (confirmDirty || attemptedPurge) && trimmedConfirm.length > 0 && !nameMatches;
  const busy = purging || loadingPreview;

  async function runPurge() {
    setAttemptedPurge(true);
    if (!nameMatches || purging) return;
    setError('');
    setPurging(true);
    try {
      const response = await api.post(`/integrations/${encodeURIComponent(feed.key)}/purge`, { confirm_name: trimmedConfirm });
      if (response.status === 202 || response.data?.accepted) {
        onCompleted?.(feed.name || feed.key);
        onClose();
        return;
      }
      setError(parseFeedPurgeError({ response }));
    } catch (err) {
      setError(parseFeedPurgeError(err));
    } finally {
      setPurging(false);
    }
  }

  const modal = (
    <div
      className="modal-overlay modal-overlay--purge"
      role="presentation"
      onClick={busy ? undefined : onClose}
    >
      <div
        className="modal-dialog modal-dialog--purge"
        role="dialog"
        aria-modal="true"
        aria-labelledby="feed-purge-modal-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-body">
          <div id="feed-purge-modal-title" className="modal-title" style={{ marginBottom: 8 }}>Purge feed data</div>
          <p style={{ margin: '0 0 12px', color: '#cbd5e1', fontSize: 13, lineHeight: 1.5 }}>
            This will remove active IOC memberships imported from this feed.
          </p>
          <FeedPurgePreviewSummary preview={preview} loading={loadingPreview} />
          <p style={{ margin: '12px 0 0', color: '#94a3b8', fontSize: 12, lineHeight: 1.5 }}>
            This operation will run in the background. You can continue using the system.
          </p>
          <label style={{ display: 'grid', gap: 4, marginTop: 12 }}>
            <span style={{ fontSize: 12, color: '#94a3b8' }}>Type feed name to confirm: <b>{feed.name}</b></span>
            <span style={{ fontSize: 11, color: '#64748b' }}>Type the exact feed name to enable purge.</span>
            <input
              value={confirmName}
              onChange={(e) => { setConfirmDirty(true); setConfirmName(e.target.value); }}
              placeholder={feed.name}
              disabled={busy}
              aria-invalid={showNameMismatch ? 'true' : undefined}
            />
            {showNameMismatch ? (
              <span style={{ fontSize: 12, color: '#fca5a5' }}>
                Feed name does not match. Please type: {expectedName}
              </span>
            ) : null}
          </label>
          {error ? <div style={{ color: '#fca5a5', fontSize: 13, marginTop: 10 }}>{error}</div> : null}
        </div>
        <div className="modal-footer">
          <button type="button" onClick={onClose} disabled={purging}>Cancel</button>
          <button
            type="button"
            onClick={() => runPurge().catch(() => {})}
            disabled={!nameMatches || busy || !preview}
            style={(!nameMatches || busy || !preview) ? { opacity: 0.55, cursor: 'not-allowed' } : undefined}
          >
            {purging ? 'Starting purge job…' : 'Purge'}
          </button>
        </div>
      </div>
    </div>
  );

  return createPortal(modal, document.body);
}

function IntegrationsPage({ title = 'Feeds', onlyKeys = null, hideKeys = null, showRunAll = true } = {}) {
  const { canWrite } = useSession();
  const requestRequiredReason = useReasonPrompt();
  const requestConfirm = useAppConfirm();
  const feedback = useAppFeedback();
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [integrations, setIntegrations] = useState([]);
  const [healthSummary, setHealthSummary] = useState(null);
  const [runningNowAll, setRunningNowAll] = useState(false);
  const [runningKeys, setRunningKeys] = useState({});
  const [togglingKeys, setTogglingKeys] = useState({});
  const [editingFeed, setEditingFeed] = useState(null);
  const [settingsDraftCron, setSettingsDraftCron] = useState('0 * * * *');
  const [settingsDraftExpiration, setSettingsDraftExpiration] = useState(defaultExpirationDraft());
  const [settingsFeedUpdateMode, setSettingsFeedUpdateMode] = useState(null);
  const [settingsError, setSettingsError] = useState('');
  const [settingsExpirationError, setSettingsExpirationError] = useState('');
  const [settingsExpirationSuccess, setSettingsExpirationSuccess] = useState('');
  const [settingsExpirationRefreshWarn, setSettingsExpirationRefreshWarn] = useState('');
  const [savingExpirationKey, setSavingExpirationKey] = useState('');
  const [activeConfirm, setActiveConfirm] = useState(null);
  const [activeConfirmError, setActiveConfirmError] = useState('');
  const [savingScheduleKey, setSavingScheduleKey] = useState('');
  const [settingsDraftAuthKey, setSettingsDraftAuthKey] = useState('');
  const [settingsMaskedAuthKey, setSettingsMaskedAuthKey] = useState(null);
  const [settingsAuthKeyConfigured, setSettingsAuthKeyConfigured] = useState(false);
  const [savingCredentialsKey, setSavingCredentialsKey] = useState('');
  const [settingsCredentialsError, setSettingsCredentialsError] = useState('');
  const [settingsCredentialsSuccess, setSettingsCredentialsSuccess] = useState('');
  const [settingsDraftRecentDays, setSettingsDraftRecentDays] = useState('3');
  const [testingCredentialsKey, setTestingCredentialsKey] = useState('');
  const [settingsCredentialsTestMessage, setSettingsCredentialsTestMessage] = useState('');
  const [settingsCredentialsTestOk, setSettingsCredentialsTestOk] = useState(false);
  const [settingsDraftConfidence, setSettingsDraftConfidence] = useState('');
  const [settingsConfidenceError, setSettingsConfidenceError] = useState('');
  const [settingsConfidenceSuccess, setSettingsConfidenceSuccess] = useState('');
  const [savingConfidenceKey, setSavingConfidenceKey] = useState('');
  const [settingsDraftColor, setSettingsDraftColor] = useState('');
  const [settingsColorError, setSettingsColorError] = useState('');
  const [settingsColorSuccess, setSettingsColorSuccess] = useState('');
  const [savingColorKey, setSavingColorKey] = useState('');
  const [purgeFeed, setPurgeFeed] = useState(null);
  const [showPurgeModal, setShowPurgeModal] = useState(false);
  const [feedActionSuccess, setFeedActionSuccess] = useState('');
  const [showArchivedFeeds, setShowArchivedFeeds] = useState(false);
  // Guard so a slower/older in-flight request can never overwrite the result of
  // a newer one (e.g. a transient first load that resolves late after the user
  // hit Refresh). Only the newest load applies state.
  const loadGuardRef = useRef(null);
  if (loadGuardRef.current === null) loadGuardRef.current = createLatestOnly();

  async function load() {
    const isStale = loadGuardRef.current.next();
    setLoading(true);
    setLoadError('');
    try {
      // One initial page load is a single idempotent GET; a brief backend/Redis/DB
      // blip is retried a bounded number of times (transient failures only) so the
      // page self-heals instead of forcing a manual refresh.
      const { data } = await getWithTransientRetry(() => api.get('/integrations'));
      if (isStale()) return [];
      const list = data?.integrations || [];
      setIntegrations(list);
      setHealthSummary(data?.health_summary || null);
      return list;
    } catch (err) {
      if (isStale()) return [];
      setIntegrations([]);
      setHealthSummary(null);
      setLoadError(apiErrorMessage(err, 'Failed to load integrations'));
      return [];
    } finally {
      if (!isStale()) setLoading(false);
    }
  }

  function syncEditingFeed(list) {
    setEditingFeed((prev) => {
      if (!prev) return prev;
      const f = (list || []).find((i) => i.key === prev.key);
      if (!f) return prev;
      return {
        ...prev,
        ...f,
        key: f.key,
        name: f.name,
        schedule: f.schedule || '0 * * * *',
        active: f.active !== false,
        feed_kind: f.feed_kind || 'built_in',
        archived_at: f.archived_at || null,
        purge_active: Boolean(f.purge_active),
        purge_status: f.purge_status || null,
        purge_status_label: f.purge_status_label || null,
        expiration_policy: f.expiration_policy,
        expiration_summary: f.expiration_summary,
        default_confidence: f.default_confidence
      };
    });
  }

  useEffect(() => { load().catch(() => {}); }, []);

  async function runNowAll() {
    if (!canWrite) return;
    const ok = await requestConfirm({
      title: 'Run all integrations?',
      description: 'All integrations will be queued now. Do you want to continue?',
      variant: 'warning',
      confirmLabel: 'Queue all'
    });
    if (!ok || runningNowAll) return;
    setRunningNowAll(true);
    try {
      const { data } = await api.post('/integrations/run-now');
      await load();
      const skipped = Array.isArray(data?.skipped) ? data.skipped.length : 0;
      feedback.success(skipped > 0
        ? `Queued ${data?.count || 0} integration(s); ${skipped} skipped (already running)`
        : 'All integrations queued');
    } catch (err) {
      feedback.error(apiErrorMessage(err, 'Failed to queue integrations'));
    } finally {
      setRunningNowAll(false);
    }
  }

  async function runNowOne(key, name, runMode = 'incremental') {
    if (!canWrite) return;
    const isUsom = key === 'usom-trcert';
    const runningKey = isUsom ? `${key}:${runMode}` : key;
    const isFull = isUsom && runMode === 'full_reconciliation';
    const ok = await requestConfirm({
      title: isFull ? 'Run full reconciliation?' : 'Queue feed run?',
      description: isFull
        ? `Run a FULL reconciliation for ${name || key}? This scans the complete USOM dataset and may take significantly longer.`
        : isUsom
          ? `Queue incremental run for ${name || key} now?`
          : `Queue ${name || key} now?`,
      variant: isFull ? 'warning' : 'primary',
      confirmLabel: isFull ? 'Run full' : 'Queue run'
    });
    if (!ok || runningKeys[runningKey]) return;
    setRunningKeys((prev) => ({ ...prev, [runningKey]: true }));
    try {
      const payload = buildIntegrationRunNowPayload(key, runMode);
      const { data } = await api.post(`/integrations/${encodeURIComponent(key)}/run-now`, payload);
      await load();
      if (isUsom) {
        feedback.success(data?.coalesced
          ? `${integrationRunModeLabel(runMode)} is already queued or running.`
          : `${integrationRunModeLabel(runMode)} queued`);
      } else {
        feedback.success('Run queued');
      }
    } catch (err) {
      feedback.error(apiErrorMessage(err, `Failed to queue ${key}`));
    } finally {
      setRunningKeys((prev) => ({ ...prev, [runningKey]: false }));
    }
  }

  async function openSettingsModal(feed) {
    if (!canWrite) return;
    setShowPurgeModal(false);
    setPurgeFeed(null);
    setSettingsError('');
    setSettingsExpirationError('');
    setSettingsExpirationSuccess('');
    setSettingsExpirationRefreshWarn('');
    setSettingsCredentialsError('');
    setSettingsCredentialsSuccess('');
    setSettingsCredentialsTestMessage('');
    setSettingsCredentialsTestOk(false);
    setSettingsConfidenceError('');
    setSettingsConfidenceSuccess('');
    setSettingsColorError('');
    setSettingsColorSuccess('');
    setSettingsDraftColor(feed.color || '');
    setSettingsDraftAuthKey('');
    setSettingsDraftCron(feed.schedule || '0 * * * *');
    setSettingsDraftConfidence(String(feed.default_confidence || '').trim().toLowerCase());
    setSettingsDraftExpiration(defaultExpirationDraft(feed.expiration_policy));
    setSettingsFeedUpdateMode(feed.feed_update_mode || null);
    const credSummary = feed.credentials_summary || null;
    setSettingsMaskedAuthKey(credSummary?.masked_auth_key || null);
    setSettingsAuthKeyConfigured(Boolean(credSummary?.auth_key_configured));
    setSettingsDraftRecentDays(String(credSummary?.recent_days ?? 3));
    setEditingFeed({
      ...feed,
      key: feed.key,
      name: feed.name,
      schedule: feed.schedule || '0 * * * *',
      active: feed.active !== false,
      feed_kind: feed.feed_kind || 'built_in',
      archived_at: feed.archived_at || null,
      purge_active: Boolean(feed.purge_active),
      purge_status: feed.purge_status || null,
      purge_status_label: feed.purge_status_label || null
    });
    try {
      const { data } = await api.get(`/threat-feeds/${encodeURIComponent(feed.key)}/expiration-policy`);
      setSettingsDraftExpiration(defaultExpirationDraft(data?.policy, data?.expiration_type_policies));
      if (data?.feed_update_mode) setSettingsFeedUpdateMode(data.feed_update_mode);
    } catch {
      setSettingsDraftExpiration(defaultExpirationDraft(feed.expiration_policy));
    }
    if (feedSupportsAuthKey(feed.key)) {
      try {
        const { data } = await api.get(`/integrations/${encodeURIComponent(feed.key)}/credentials`);
        setSettingsMaskedAuthKey(data?.masked_auth_key || null);
        setSettingsAuthKeyConfigured(Boolean(data?.auth_key_configured));
        if (data?.recent_days != null) {
          setSettingsDraftRecentDays(String(data.recent_days));
        }
      } catch {
        // keep list summary if credentials endpoint unavailable
      }
    }
  }

  function closeSettingsModal() {
    if (
      savingScheduleKey
      || savingCredentialsKey
      || savingConfidenceKey
      || savingExpirationKey
      || savingColorKey
      || testingCredentialsKey
    ) return;
    setEditingFeed(null);
    setSettingsError('');
  }

  async function saveSettingsConfidence() {
    if (!canWrite || !editingFeed || !settingsDraftConfidence) return;
    const { key } = editingFeed;
    if (savingConfidenceKey) return;

    setSettingsConfidenceError('');
    setSettingsConfidenceSuccess('');
    setSavingConfidenceKey(key);
    try {
      await api.patch(`/integrations/${encodeURIComponent(key)}/default-confidence`, {
        default_confidence: settingsDraftConfidence
      });
      setSettingsConfidenceSuccess('Default confidence updated. Inherited IOC confidence will reflect this at read time.');
      const list = await load();
      syncEditingFeed(list);
    } catch (err) {
      setSettingsConfidenceError(apiErrorMessage(err, 'Failed to update default confidence'));
    } finally {
      setSavingConfidenceKey('');
    }
  }

  async function saveSettingsColor() {
    if (!canWrite || !editingFeed) return;
    const { key } = editingFeed;
    if (savingColorKey) return;
    if (!isSavableColor(settingsDraftColor)) {
      setSettingsColorError('Badge color must be a hex value like #7c3aed, or left blank.');
      return;
    }

    setSettingsColorError('');
    setSettingsColorSuccess('');
    setSavingColorKey(key);
    try {
      await api.put(`/integrations/${encodeURIComponent(key)}/color`, {
        color: String(settingsDraftColor || '').trim() || null
      });
      setSettingsColorSuccess('Badge color updated.');
      invalidateSourceColorCatalog();
      const list = await load();
      syncEditingFeed(list);
    } catch (err) {
      setSettingsColorError(apiErrorMessage(err, 'Failed to update badge color'));
    } finally {
      setSavingColorKey('');
    }
  }

  function requestActiveChange() {
    if (!canWrite || !editingFeed) return;
    setActiveConfirmError('');
    setActiveConfirm({
      key: editingFeed.key,
      name: editingFeed.name,
      mode: editingFeed.active ? 'disable' : 'enable'
    });
  }

  function closeActiveConfirm() {
    if (togglingKeys[activeConfirm?.key]) return;
    setActiveConfirm(null);
    setActiveConfirmError('');
  }

  async function confirmActiveChange() {
    if (!canWrite || !activeConfirm) return;
    const { key, mode } = activeConfirm;
    const nextActive = mode === 'enable';
    if (togglingKeys[key]) return;

    setActiveConfirmError('');
    setTogglingKeys((prev) => ({ ...prev, [key]: true }));
    try {
      await api.patch(`/integrations/${encodeURIComponent(key)}/active`, { active: nextActive });
      setActiveConfirm(null);
      const list = await load();
      syncEditingFeed(list);
    } catch (err) {
      setActiveConfirmError(apiErrorMessage(err, 'Failed to update feed active state'));
    } finally {
      setTogglingKeys((prev) => ({ ...prev, [key]: false }));
    }
  }

  async function archiveFeedFromSettings() {
    if (!canWrite || !editingFeed) return;
    const feed = editingFeed;
    const ok = await requestConfirm({
      title: 'Archive feed?',
      description: `Archive feed "${feed.name}"? It will be hidden from the default list and scheduling will stop.`,
      variant: 'danger',
      confirmLabel: 'Archive'
    });
    if (!ok) return;
    try {
      await api.patch(`/integrations/${encodeURIComponent(feed.key)}/archive`);
      const list = await load();
      syncEditingFeed(list);
      setFeedActionSuccess(`Feed "${feed.name}" archived.`);
      feedback.success(`Feed "${feed.name}" archived.`);
    } catch (err) {
      feedback.error(apiErrorMessage(err, 'Failed to archive feed'));
    }
  }

  async function restoreFeedFromSettings() {
    if (!canWrite || !editingFeed) return;
    const feed = editingFeed;
    try {
      await api.patch(`/integrations/${encodeURIComponent(feed.key)}/restore`);
      const list = await load();
      syncEditingFeed(list);
      setFeedActionSuccess(`Feed "${feed.name}" restored.`);
      feedback.success(`Feed "${feed.name}" restored.`);
    } catch (err) {
      feedback.error(apiErrorMessage(err, 'Failed to restore feed'));
    }
  }

  function openPurgeFromEdit(feed) {
    if (!canWrite || !feed?.key) return;
    setPurgeFeed({ key: feed.key, name: feed.name });
    setShowPurgeModal(true);
    setEditingFeed(null);
  }

  function closePurgeModal() {
    setShowPurgeModal(false);
    setPurgeFeed(null);
  }

  function handlePurgeCompleted(feedName) {
    setFeedActionSuccess(`Purge job started for ${feedName}. This may take a few minutes. You can continue using the system.`);
    load().catch(() => {});
  }

  async function saveSettingsCredentials() {
    if (!canWrite || !editingFeed || !feedSupportsAuthKey(editingFeed.key)) return;
    const { key } = editingFeed;
    if (savingCredentialsKey || !settingsDraftAuthKey.trim()) return;

    setSettingsCredentialsError('');
    setSettingsCredentialsSuccess('');
    const reason = await requestRequiredReason('Update integration credentials');
    if (!reason) return;
    setSavingCredentialsKey(key);
    try {
      const payload = { auth_key: settingsDraftAuthKey.trim(), reason };
      if (AUTH_KEY_FEED_CONFIG[key]?.supportsRecentDays) {
        payload.recent_days = Number(settingsDraftRecentDays);
      }
      const { data } = await api.put(`/integrations/${encodeURIComponent(key)}/credentials`, payload);
      setSettingsMaskedAuthKey(data?.masked_auth_key || null);
      setSettingsAuthKeyConfigured(Boolean(data?.auth_key_configured));
      if (data?.recent_days != null) {
        setSettingsDraftRecentDays(String(data.recent_days));
      }
      setSettingsDraftAuthKey('');
      setSettingsCredentialsSuccess(AUTH_KEY_FEED_CONFIG[key]?.saveSuccess || 'Auth-Key saved.');
      await load();
    } catch (err) {
      setSettingsCredentialsError(apiErrorMessage(err, AUTH_KEY_FEED_CONFIG[key]?.saveError || 'Failed to save Auth-Key'));
    } finally {
      setSavingCredentialsKey('');
    }
  }

  async function testSettingsCredentials() {
    if (!canWrite || !editingFeed || !feedSupportsAuthKey(editingFeed.key)) return;
    const { key } = editingFeed;
    if (testingCredentialsKey || savingCredentialsKey) return;
    if (!settingsDraftAuthKey.trim() && !settingsAuthKeyConfigured) return;

    setSettingsCredentialsTestMessage('');
    setSettingsCredentialsTestOk(false);
    setTestingCredentialsKey(key);
    try {
      const payload = {};
      if (settingsDraftAuthKey.trim()) {
        payload.auth_key = settingsDraftAuthKey.trim();
      }
      if (AUTH_KEY_FEED_CONFIG[key]?.supportsRecentDays) {
        payload.recent_days = Number(settingsDraftRecentDays);
      }
      const { data } = await api.post(`/integrations/${encodeURIComponent(key)}/credentials/test`, payload);
      setSettingsCredentialsTestOk(Boolean(data?.ok));
      setSettingsCredentialsTestMessage(data?.message || (data?.ok ? 'Connection successful' : 'Connection failed'));
    } catch (err) {
      setSettingsCredentialsTestOk(false);
      setSettingsCredentialsTestMessage(apiErrorMessage(err, 'Connection test failed'));
    } finally {
      setTestingCredentialsKey('');
    }
  }

  async function saveSettingsSchedule() {
    if (!canWrite || !editingFeed) return;
    const { key } = editingFeed;
    if (savingScheduleKey) return;

    setSettingsError('');
    setSavingScheduleKey(key);
    try {
      await api.put(`/integrations/${encodeURIComponent(key)}/schedule`, { schedule_cron: settingsDraftCron });
      const list = await load();
      syncEditingFeed(list);
      setSettingsDraftCron(settingsDraftCron);
    } catch (err) {
      setSettingsError(apiErrorMessage(err, 'Failed to update schedule'));
    } finally {
      setSavingScheduleKey('');
    }
  }

  async function saveSettingsExpiration() {
    if (!canWrite || !editingFeed) return;
    const { key } = editingFeed;
    if (savingExpirationKey) return;
    setSettingsExpirationError('');
    setSettingsExpirationSuccess('');
    setSettingsExpirationRefreshWarn('');
    setSavingExpirationKey(key);

    let patchData;
    try {
      const { data } = await api.patch(
        `/threat-feeds/${encodeURIComponent(key)}/expiration-policy`,
        buildExpirationFullPatchPayload(settingsDraftExpiration)
      );
      patchData = data;
    } catch (err) {
      setSettingsExpirationError(apiErrorMessage(err, 'Failed to update expiration policy'));
      return;
    } finally {
      setSavingExpirationKey('');
    }

    if (patchData?.success === false) {
      setSettingsExpirationError(patchData.error || 'Failed to update expiration policy');
      return;
    }

    const policy = patchData?.policy;
    const summary = patchData?.summary;
    if (policy) {
      setSettingsDraftExpiration(defaultExpirationDraft(policy, patchData?.expiration_type_policies));
      setIntegrations((prev) => prev.map((i) => (
        i.key === key
          ? { ...i, expiration_policy: policy, expiration_summary: summary || i.expiration_summary }
          : i
      )));
    }

    setSettingsExpirationSuccess('Expiration policy updated');

    try {
      const list = await load();
      syncEditingFeed(list);
    } catch {
      setSettingsExpirationRefreshWarn('Policy saved, but refreshing the feed list failed. Values in this dialog are up to date.');
    }
  }

  const visibleIntegrations = integrations.filter((i) => {
    if (String(i.feed_kind || 'built_in') === 'custom') return false;
    if (!showArchivedFeeds && i.archived_at) return false;
    if (Array.isArray(onlyKeys) && onlyKeys.length) return onlyKeys.includes(i.key);
    if (Array.isArray(hideKeys) && hideKeys.length) return !hideKeys.includes(i.key);
    return true;
  });

  const hasArchivedFeeds = integrations.some((i) => i.archived_at);

  const metricFromFeed = (feed, key) => {
    const m = feed?.last_run_metrics;
    if (m && m.available === false && key !== 'processed') return 0;
    if (m && m[key] != null) return Number(m[key] || 0);
    const flatKey = {
      processed: 'last_records_processed',
      inserted: 'last_records_inserted',
      updated: 'last_records_updated',
      unchanged: 'last_records_unchanged',
      reactivated: 'last_records_reactivated',
      removed: 'last_records_removed',
      // DEPRECATED: kept only so an old cached API response still resolves. New UI
      // reads 'unchanged'.
      duplicate: 'last_records_duplicate',
      skipped: 'last_records_skipped',
      suppressed: 'last_records_suppressed',
      failed: 'last_records_failed'
    }[key];
    const v = feed?.[flatKey];
    return v === null || v === undefined ? 0 : Number(v || 0);
  };

  const summary = healthSummary || {
    total_feeds: visibleIntegrations.length,
    enabled_feeds: visibleIntegrations.filter((i) => i.active !== false).length,
    active_feeds: visibleIntegrations.filter((i) => i.active !== false).length,
    failing_feeds: visibleIntegrations.filter((i) => {
      return ['failed', 'degraded'].includes(String(i.health_state || '').toLowerCase()) || Number(i.consecutive_failures || 0) > 0;
    }).length,
    last_run_new_total: visibleIntegrations.reduce((acc, i) => acc + metricFromFeed(i, 'inserted'), 0),
    last_run_inserted_total: visibleIntegrations.reduce((acc, i) => acc + metricFromFeed(i, 'inserted'), 0),
    last_run_processed_total: visibleIntegrations.reduce((acc, i) => acc + metricFromFeed(i, 'processed'), 0)
  };

  const showHealthDashboard = showRunAll && !onlyKeys;

  return (
    <AppShell>
      <div className="page-content">
      <section className="integrations-feeds-page" style={{ border: '1px solid #334155', borderRadius: 12, background: '#111827', padding: 16, marginBottom: 14 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <div>
            <h2 style={{ marginTop: 0, color: '#f1f5f9' }}>{title}</h2>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {showRunAll ? <button onClick={runNowAll} disabled={runningNowAll || !canWrite}>{runningNowAll ? 'Queueing...' : 'Run now (all)'}</button> : null}
            {hasArchivedFeeds ? (
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: '#94a3b8', fontSize: 12 }}>
                <input type="checkbox" checked={showArchivedFeeds} onChange={(e) => setShowArchivedFeeds(e.target.checked)} />
                Show archived
              </label>
            ) : null}
            {showHealthDashboard ? <Link to="/threat-intelligence/queue" style={{ padding: '6px 10px', borderRadius: 8, border: '1px solid #475569', color: '#cbd5e1', textDecoration: 'none', fontSize: 13 }}>View job queue status</Link> : null}
            <button onClick={() => load().catch(() => {})}>Refresh</button>
          </div>
        </div>

        {loadError ? <div style={{ marginTop: 10, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>{loadError}</div> : null}
        {feedActionSuccess ? (
          <div style={{ marginTop: 10, padding: '8px 10px', borderRadius: 8, border: '1px solid #166534', color: '#86efac', background: 'rgba(20,83,45,0.2)', fontSize: 13 }}>
            {feedActionSuccess}
          </div>
        ) : null}

        {showHealthDashboard ? (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: 10, marginTop: 14, marginBottom: 14 }}>
            <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
              <div style={{ fontSize: 11, color: '#94a3b8' }}>Total Feeds</div>
              <div style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0' }}>{summary.total_feeds}</div>
            </div>
            <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
              <div style={{ fontSize: 11, color: '#94a3b8' }}>Healthy</div>
              <div style={{ fontSize: 22, fontWeight: 700, color: '#86efac' }}>{summary.healthy_feeds ?? 0}</div>
            </div>
            <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
              <div style={{ fontSize: 11, color: '#94a3b8' }}>Needs Attention</div>
              <div style={{ fontSize: 22, fontWeight: 700, color: (summary.needs_attention_feeds ?? 0) > 0 ? '#fcd34d' : '#e2e8f0' }}>{summary.needs_attention_feeds ?? 0}</div>
            </div>
            <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
              <div style={{ fontSize: 11, color: '#94a3b8' }}>Running / Queued</div>
              <div style={{ fontSize: 22, fontWeight: 700, color: (summary.running_queued_feeds ?? 0) > 0 ? '#93c5fd' : '#e2e8f0' }}>{summary.running_queued_feeds ?? 0}</div>
            </div>
            {summary.changes_24h?.available ? (
              <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
                <div style={{ fontSize: 11, color: '#94a3b8' }}>Last 24h Changes</div>
                <div style={{ fontSize: 15, fontWeight: 700, color: '#e2e8f0', marginTop: 6, lineHeight: 1.35 }}>
                  {Number(summary.changes_24h.new || 0).toLocaleString()} new
                  <span style={{ color: '#64748b', fontWeight: 500 }}> · </span>
                  {Number(summary.changes_24h.updated || 0).toLocaleString()} updated
                </div>
              </div>
            ) : null}
          </div>
        ) : null}

        {loading ? <div style={{ color: '#94a3b8' }}>Loading...</div> : (
          <div className="integrations-feeds-table-scroll">
            <table className="ioc-table integrations-feeds-table" width="100%" cellPadding="8" style={{ borderCollapse: 'collapse', background: '#0f172a', fontSize: 12, fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace" }}>
              <colgroup>
                <col className="integrations-feeds-col-feed" />
                <col className="integrations-feeds-col-state" />
                <col className="integrations-feeds-col-health" />
                <col className="integrations-feeds-col-last-run" />
                <col className="integrations-feeds-col-metrics" />
                <col className="integrations-feeds-col-next-run" />
                <col className="integrations-feeds-col-action" />
              </colgroup>
              <thead>
                <tr style={{ textAlign: 'left', borderBottom: '1px solid #334155', background: '#1f2937', color: '#cbd5e1' }}>
                  <th>Feed</th>
                  <th>State</th>
                  <th>Health</th>
                  <th>Last Run</th>
                  <th>Last Result</th>
                  <th>Next Run</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {visibleIntegrations.length ? visibleIntegrations.map((i) => {
                  const isActive = i.active !== false;
                  const isArchived = Boolean(i.archived_at);
                  const purgeActive = Boolean(i.purge_active);
                  const canRunNow = isActive && !isArchived && !purgeActive;
                  const health = feedHealthPresentation(i);
                  const state = isArchived
                    ? { label: 'Archived', color: '#cbd5e1', bg: 'rgba(100,116,139,0.18)', border: '#64748b' }
                    : feedStatePresentation(isActive);
                  const lastRunCell = formatFeedLastRunCell(i);
                  const nextRunCell = formatFeedNextRunCell(i, canRunNow);
                  return (
                    <tr key={i.key} style={{ borderBottom: '1px solid #1e293b', opacity: isActive && !isArchived ? 1 : 0.78 }}>
                      <td className="integrations-feeds-feed-name" style={{ color: '#e2e8f0', fontWeight: 600 }}>
                        <span style={{ display: 'inline-flex', borderRadius: 999, padding: '2px 9px', fontSize: 12, fontWeight: 700, ...sourceColorBadgeStyle(i.color || DEFAULT_SOURCE_COLOR) }}>{i.name}</span>
                        {i.purge_status_label ? (
                          <div style={{ marginTop: 4 }}>
                            <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 999, fontSize: 10, fontWeight: 700, color: i.purge_status === 'failed' ? '#fca5a5' : '#fcd34d', background: i.purge_status === 'failed' ? 'rgba(127,29,29,0.25)' : 'rgba(120,53,15,0.25)', border: `1px solid ${i.purge_status === 'failed' ? '#7f1d1d' : '#854d0e'}` }}>
                              {i.purge_status_label}
                            </span>
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 999, fontSize: 11, fontWeight: 700, color: state.color, background: state.bg, border: `1px solid ${state.border}`, whiteSpace: 'nowrap' }}>
                          {state.label}
                        </span>
                      </td>
                      <td>
                        <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 999, fontSize: 11, fontWeight: 700, color: health.color, background: health.bg, border: `1px solid ${health.border}` }}>
                          {health.label}
                        </span>
                        {health.runtimeLabel ? (
                          <div style={{ marginTop: 4, color: '#93c5fd', fontSize: 10, fontWeight: 600 }}>{health.runtimeLabel}</div>
                        ) : null}
                        {i.reconciliation_warning ? (
                          <div style={{ marginTop: 4, maxWidth: 160, color: i.reconciliation_health_state === 'degraded' ? '#fca5a5' : '#fcd34d', fontSize: 10, lineHeight: 1.35 }}>
                            {i.reconciliation_warning}
                          </div>
                        ) : null}
                      </td>
                      <td style={{ whiteSpace: 'nowrap', color: '#94a3b8', fontSize: 11 }} title={lastRunCell.title}>
                        {lastRunCell.primary}
                      </td>
                      <td><LastRunMetricsCell feed={i} /></td>
                      <td style={{ whiteSpace: 'nowrap', color: '#94a3b8', fontSize: 11 }} title={nextRunCell.title}>
                        {nextRunCell.primary}
                      </td>
                      <td className="integrations-feeds-action-cell">
                        <div className="integrations-feeds-action-buttons" style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-start' }}>
                          <button type="button" className={buttonClassName({ size: 'compact' })} onClick={() => runNowOne(i.key, i.name, 'incremental')} disabled={Boolean(runningKeys[i.key === 'usom-trcert' ? `${i.key}:incremental` : i.key]) || !canWrite || !canRunNow} title={purgeActive ? 'A purge job is running for this feed.' : (!canRunNow ? 'Enable the feed before running manually.' : undefined)}>
                            {runningKeys[i.key === 'usom-trcert' ? `${i.key}:incremental` : i.key] ? 'Queueing...' : (i.key === 'usom-trcert' ? 'Run Incremental' : 'Run now')}
                          </button>
                          {i.key === 'usom-trcert' ? (
                            <button type="button" className={buttonClassName({ size: 'compact' })} onClick={() => runNowOne(i.key, i.name, 'full_reconciliation')} disabled={Boolean(runningKeys[`${i.key}:full_reconciliation`]) || !canWrite || !canRunNow}>
                              {runningKeys[`${i.key}:full_reconciliation`] ? 'Queueing...' : 'Full Reconciliation'}
                            </button>
                          ) : null}
                          {canWrite ? (
                            <button type="button" className={buttonClassName({ size: 'compact' })} onClick={() => { setFeedActionSuccess(''); openSettingsModal(i); }}>
                              Edit
                            </button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                }) : (
                  <tr><td colSpan={7} style={{ color: '#94a3b8', padding: 12 }}>No feeds found.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>
      </div>

      {editingFeed ? (
        <FeedSettingsModal
          feed={editingFeed}
          feedUpdateMode={settingsFeedUpdateMode}
          draftCron={settingsDraftCron}
          onDraftChange={setSettingsDraftCron}
          draftExpiration={settingsDraftExpiration}
          onExpirationChange={setSettingsDraftExpiration}
          draftConfidence={settingsDraftConfidence}
          onConfidenceChange={setSettingsDraftConfidence}
          savingConfidence={Boolean(savingConfidenceKey)}
          confidenceError={settingsConfidenceError}
          confidenceSuccess={settingsConfidenceSuccess}
          onSaveConfidence={() => saveSettingsConfidence().catch(() => {})}
          draftColor={settingsDraftColor}
          onColorChange={setSettingsDraftColor}
          savingColor={Boolean(savingColorKey)}
          colorError={settingsColorError}
          colorSuccess={settingsColorSuccess}
          onSaveColor={() => saveSettingsColor().catch(() => {})}
          draftAuthKey={settingsDraftAuthKey}
          onAuthKeyChange={setSettingsDraftAuthKey}
          maskedAuthKey={settingsMaskedAuthKey}
          authKeyConfigured={settingsAuthKeyConfigured}
          draftRecentDays={settingsDraftRecentDays}
          onRecentDaysChange={setSettingsDraftRecentDays}
          testingCredentials={Boolean(testingCredentialsKey)}
          credentialsTestMessage={settingsCredentialsTestMessage}
          credentialsTestOk={settingsCredentialsTestOk}
          onTestCredentials={() => testSettingsCredentials().catch(() => {})}
          savingSchedule={Boolean(savingScheduleKey)}
          savingExpiration={Boolean(savingExpirationKey)}
          savingCredentials={Boolean(savingCredentialsKey)}
          credentialsError={settingsCredentialsError}
          credentialsSuccess={settingsCredentialsSuccess}
          error={settingsError}
          expirationError={settingsExpirationError}
          expirationSuccess={settingsExpirationSuccess}
          expirationRefreshWarn={settingsExpirationRefreshWarn}
          onClose={closeSettingsModal}
          onRequestActiveChange={requestActiveChange}
          onSaveSchedule={() => saveSettingsSchedule().catch(() => {})}
          onSaveExpiration={() => saveSettingsExpiration().catch(() => {})}
          onSaveCredentials={() => saveSettingsCredentials().catch(() => {})}
          onOpenPurge={() => openPurgeFromEdit(editingFeed)}
          onArchive={() => archiveFeedFromSettings().catch(() => {})}
          onRestore={() => restoreFeedFromSettings().catch(() => {})}
          onRunFullReconciliation={() => runNowOne(editingFeed.key, editingFeed.name, 'full_reconciliation').catch(() => {})}
          runningFullReconciliation={Boolean(runningKeys[`${editingFeed.key}:full_reconciliation`])}
          purgeActive={Boolean(editingFeed?.purge_active)}
          canWrite={canWrite}
        />
      ) : null}

      {activeConfirm ? (
        <FeedActiveConfirmModal
          feed={activeConfirm}
          mode={activeConfirm.mode}
          loading={Boolean(togglingKeys[activeConfirm.key])}
          error={activeConfirmError}
          onCancel={closeActiveConfirm}
          onConfirm={() => confirmActiveChange().catch(() => {})}
        />
      ) : null}

      <FeedPurgeModal
        feed={purgeFeed}
        open={showPurgeModal && Boolean(purgeFeed)}
        onClose={closePurgeModal}
        onCompleted={handlePurgeCompleted}
      />
    </AppShell>
  );
}


function IntegrationsQueueStatusPage() {
  const { isAdmin } = useSession();
  const [loading, setLoading] = useState(true);
  const [queue, setQueue] = useState({ counts: { waiting: 0, active: 0, delayed: 0, failed: 0, completed: 0 }, jobs: [], pagination: { page: 1, page_size: 25, total: 0, total_pages: 1 } });
  const [integrations, setIntegrations] = useState([]);
  const [tableWidths, setTableWidths] = useState({
    id: 120, integration: 180, name: 160, state: 100, queued: 160, started: 160, finished: 160, duration: 100, result: 240
  });
  const [resizeState, setResizeState] = useState(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [search, setSearch] = useState('');
  const [windowValue, setWindowValue] = useState('24h');
  const [integrationFilter, setIntegrationFilter] = useState('');
  const [stateFilter, setStateFilter] = useState('');
  const [customFrom, setCustomFrom] = useState('');
  const [customTo, setCustomTo] = useState('');
  const [expandedId, setExpandedId] = useState(null);
  const [recoverPreview, setRecoverPreview] = useState(null);
  const [recoverLoading, setRecoverLoading] = useState(false);
  const [recoverError, setRecoverError] = useState('');
  const [loadError, setLoadError] = useState('');

  function toIsoOrUndefined(localValue) {
    if (!localValue) return undefined;
    const ms = Date.parse(localValue);
    if (!Number.isFinite(ms)) return undefined;
    return new Date(ms).toISOString();
  }

  async function load(
    targetPage = page,
    targetPageSize = pageSize,
    targetSearch = search,
    targetWindow = windowValue,
    targetIntegration = integrationFilter,
    targetState = stateFilter,
    targetFrom = customFrom,
    targetTo = customTo
  ) {
    setLoading(true);
    setLoadError('');
    try {
      const params = {
        queue_page: targetPage,
        queue_page_size: targetPageSize,
        queue_search: targetSearch || undefined,
        queue_window: targetWindow,
        queue_integration: targetIntegration || undefined,
        queue_state: targetState || undefined
      };
      if (targetWindow === 'custom') {
        params.queue_from = toIsoOrUndefined(targetFrom);
        params.queue_to = toIsoOrUndefined(targetTo);
      }
      const { data } = await api.get('/integrations', { params });
      setQueue(data?.queue || { counts: { waiting: 0, active: 0, delayed: 0, failed: 0, completed: 0 }, jobs: [], pagination: { page: 1, page_size: 25, total: 0, total_pages: 1 } });
      if (Array.isArray(data?.integrations)) setIntegrations(data.integrations);
    } catch (err) {
      setLoadError(err?.response?.data?.message || 'Failed to load queue');
      setQueue({ counts: { waiting: 0, active: 0, delayed: 0, failed: 0, completed: 0 }, jobs: [], pagination: { page: 1, page_size: targetPageSize, total: 0, total_pages: 1 } });
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (windowValue === 'custom') return;
    load(page, pageSize, search, windowValue, integrationFilter, stateFilter, customFrom, customTo).catch(() => {});
  }, [page, pageSize, search, windowValue, integrationFilter, stateFilter]);

  useEffect(() => {
    if (!resizeState) return undefined;
    function onMove(e) {
      const delta = e.clientX - resizeState.startX;
      const next = Math.max(80, resizeState.startWidth + delta);
      setTableWidths((prev) => ({ ...prev, [resizeState.col]: next }));
    }
    function onUp() { setResizeState(null); }
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, [resizeState]);

  function startResize(col, e) {
    e.preventDefault();
    e.stopPropagation();
    setResizeState({ col, startX: e.clientX, startWidth: tableWidths[col] || 120 });
  }

  async function previewRecover() {
    if (!isAdmin) return;
    setRecoverLoading(true);
    setRecoverError('');
    try {
      const { data } = await api.post('/integrations/queue/recover?dry_run=true');
      setRecoverPreview(data);
    } catch (err) {
      setRecoverError(err?.response?.data?.message || 'Failed to preview recovery');
      setRecoverPreview(null);
    } finally {
      setRecoverLoading(false);
    }
  }

  async function applyRecover() {
    if (!isAdmin) return;
    setRecoverLoading(true);
    setRecoverError('');
    try {
      await api.post('/integrations/queue/recover');
      setRecoverPreview(null);
      await load(page, pageSize, search, windowValue, integrationFilter, stateFilter, customFrom, customTo);
    } catch (err) {
      setRecoverError(err?.response?.data?.message || 'Failed to recover queue');
    } finally {
      setRecoverLoading(false);
    }
  }

  function applyCustomRange() {
    setPage(1);
    load(1, pageSize, search, 'custom', integrationFilter, stateFilter, customFrom, customTo).catch(() => {});
  }

  const qh = queue.queue_health || {};
  const colCount = 9;
  const resultToneColor = {
    success: '#86efac',
    danger: '#fca5a5',
    warning: '#fcd34d',
    neutral: '#94a3b8'
  };

  const feedOptions = useMemo(() => {
    const seen = new Set();
    const opts = [];
    for (const feed of integrations || []) {
      const key = String(feed.key || '').trim();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      opts.push({ key, name: feed.name || key });
    }
    return opts.sort((a, b) => String(a.name).localeCompare(String(b.name)));
  }, [integrations]);

  return (
    <AppShell>
      <section style={{ border: '1px solid #334155', borderRadius: 12, background: '#111827', padding: 16, marginBottom: 14 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <h2 style={{ marginTop: 0, color: '#f1f5f9' }}>Job Queue Status</h2>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {isAdmin ? (
              <button type="button" onClick={() => previewRecover().catch(() => {})} disabled={recoverLoading}>
                {recoverLoading ? 'Checking...' : 'Recover Queue'}
              </button>
            ) : null}
            <button
              type="button"
              onClick={() => load(page, pageSize, search, windowValue, integrationFilter, stateFilter, customFrom, customTo).catch(() => {})}
            >
              Refresh
            </button>
          </div>
        </div>
        {qh.queue_health ? (
          <div className={queueHealthPanelClass(qh.queue_health)} style={{ marginBottom: 12, padding: 12, borderRadius: 8, fontSize: 13, lineHeight: 1.7 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16, color: '#e2e8f0' }}>
              <span><b>Worker:</b> {qh.worker_status || '-'}</span>
              <span><b>Queue health:</b> <span style={{ color: queueHealthColor(qh.queue_health), fontWeight: 700 }}>{qh.queue_health}</span></span>
              <span><b>BullMQ active:</b> {qh.bullmq_active ?? '-'}</span>
              <span><b>BullMQ stalled:</b> {qh.bullmq_stalled ?? '-'}</span>
              <span><b>DB running:</b> {qh.db_running ?? '-'}</span>
              <span><b>Recovery needed:</b> {qh.recovery_needed ? 'yes' : 'no'}</span>
              {qh.queued_recovery_needed ? (
                <span style={{ color: '#f59e0b' }}><b>Stale queued:</b> {qh.stale_queued_count}</span>
              ) : null}
            </div>
            {(qh.warnings || []).length ? (
              <ul className="queue-health-warnings">
                {qh.warnings.map((w) => <li key={w}>{w}</li>)}
              </ul>
            ) : null}
          </div>
        ) : null}
        {recoverError ? <div className="queue-recover-error" style={{ marginBottom: 8, fontSize: 13 }}>{recoverError}</div> : null}
        {loadError ? <div className="queue-recover-error" style={{ marginBottom: 8, fontSize: 13 }}>{loadError}</div> : null}
        {recoverPreview ? (
          <div className="queue-recover-preview" style={{ marginBottom: 12, padding: 12, borderRadius: 8, fontSize: 13 }}>
            <div><b>Dry-run:</b> would reconcile <b>{recoverPreview.reconciled_count || 0}</b> item(s).</div>
            {(recoverPreview.stale_queued_jobs || []).length > 0 ? (
              <div style={{ marginTop: 6 }}>
                <b>Stale queued jobs ({recoverPreview.stale_queued_jobs.length}):</b>
                <ul style={{ margin: '4px 0 0 0', paddingLeft: 18 }}>
                  {recoverPreview.stale_queued_jobs.map((j) => (
                    <li key={j.job_id} style={{ color: '#fcd34d' }}>
                      #{j.job_id} · {j.integration_key} · queued {Math.round((j.age_seconds || 0) / 60)}m ago
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            <div style={{ marginTop: 8, display: 'flex', gap: 8 }}>
              <button type="button" onClick={() => applyRecover().catch(() => {})} disabled={recoverLoading}>Confirm recover</button>
              <button type="button" onClick={() => setRecoverPreview(null)}>Cancel</button>
            </div>
          </div>
        ) : null}
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 }}>
          <input
            value={search}
            onChange={(e) => { setPage(1); setSearch(e.target.value); }}
            placeholder="Search all columns..."
            style={{ minWidth: 220, ...queuePageInputStyle }}
          />
          <select value={windowValue} onChange={(e) => { setPage(1); setWindowValue(e.target.value); }} style={queuePageInputStyle}>
            <option value="24h">24 hours</option>
            <option value="7d">7 days</option>
            <option value="30d">30 days</option>
            <option value="custom">Custom</option>
          </select>
          <select
            value={integrationFilter}
            onChange={(e) => { setPage(1); setIntegrationFilter(e.target.value); }}
            style={queuePageInputStyle}
          >
            <option value="">All integrations</option>
            {feedOptions.map((f) => (
              <option key={f.key} value={f.key}>{f.name}</option>
            ))}
          </select>
          <select
            value={stateFilter}
            onChange={(e) => { setPage(1); setStateFilter(e.target.value); }}
            style={queuePageInputStyle}
          >
            <option value="">All states</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="success">Success</option>
            <option value="failed">Failed</option>
            <option value="skipped">Skipped</option>
          </select>
          <select value={pageSize} onChange={(e) => { setPage(1); setPageSize(Number(e.target.value)); }} style={queuePageInputStyle}>
            <option value={25}>25 rows</option>
            <option value={50}>50 rows</option>
            <option value={100}>100 rows</option>
          </select>
        </div>
        {windowValue === 'custom' ? (
          <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 }}>
            <label style={{ color: '#94a3b8', fontSize: 12 }}>
              From
              <input
                type="datetime-local"
                value={customFrom}
                onChange={(e) => setCustomFrom(e.target.value)}
                style={{ display: 'block', marginTop: 4, ...queuePageInputStyle }}
              />
            </label>
            <label style={{ color: '#94a3b8', fontSize: 12 }}>
              To
              <input
                type="datetime-local"
                value={customTo}
                onChange={(e) => setCustomTo(e.target.value)}
                style={{ display: 'block', marginTop: 4, ...queuePageInputStyle }}
              />
            </label>
            <button type="button" onClick={() => applyCustomRange()} style={{ marginTop: 16 }}>Apply range</button>
          </div>
        ) : null}
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', marginBottom: 10, fontSize: 14, color: '#cbd5e1' }}>
          <span>Waiting: <b style={{ color: '#f1f5f9' }}>{queue.counts?.waiting || 0}</b></span>
          <span>Active: <b style={{ color: '#f1f5f9' }}>{queue.counts?.active || 0}</b></span>
          <span>Delayed: <b style={{ color: '#f1f5f9' }}>{queue.counts?.delayed || 0}</b></span>
          <span>Failed: <b style={{ color: '#f1f5f9' }}>{queue.counts?.failed || 0}</b></span>
          <span>Completed: <b style={{ color: '#f1f5f9' }}>{queue.counts?.completed || 0}</b></span>
        </div>
        <div style={{ overflowX: 'auto' }}>
          <table className="ioc-table" width="100%" cellPadding="10" style={{ borderCollapse: 'collapse', background: '#0f172a', tableLayout: 'fixed', fontSize: 13, fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace" }}>
            <colgroup>
              <col style={{ width: tableWidths.id }} />
              <col style={{ width: tableWidths.integration }} />
              <col style={{ width: tableWidths.name }} />
              <col style={{ width: tableWidths.state }} />
              <col style={{ width: tableWidths.queued }} />
              <col style={{ width: tableWidths.started }} />
              <col style={{ width: tableWidths.finished }} />
              <col style={{ width: tableWidths.duration }} />
              <col style={{ width: tableWidths.result }} />
            </colgroup>
            <thead>
              <tr style={{ textAlign: 'left', borderBottom: '1px solid #334155', background: '#1f2937', color: '#e2e8f0' }}>
                <th style={{ position: 'relative' }}>Job ID<div onMouseDown={(e) => startResize('id', e)} style={{ position:'absolute', right:0, top:0, width:8, height:'100%', cursor:'col-resize' }} /></th>
                <th style={{ position: 'relative' }}>Integration<div onMouseDown={(e) => startResize('integration', e)} style={{ position:'absolute', right:0, top:0, width:8, height:'100%', cursor:'col-resize' }} /></th>
                <th style={{ position: 'relative' }}>Name<div onMouseDown={(e) => startResize('name', e)} style={{ position:'absolute', right:0, top:0, width:8, height:'100%', cursor:'col-resize' }} /></th>
                <th style={{ position: 'relative' }}>State<div onMouseDown={(e) => startResize('state', e)} style={{ position:'absolute', right:0, top:0, width:8, height:'100%', cursor:'col-resize' }} /></th>
                <th style={{ position: 'relative' }}>Queued At<div onMouseDown={(e) => startResize('queued', e)} style={{ position:'absolute', right:0, top:0, width:8, height:'100%', cursor:'col-resize' }} /></th>
                <th style={{ position: 'relative' }}>Started At<div onMouseDown={(e) => startResize('started', e)} style={{ position:'absolute', right:0, top:0, width:8, height:'100%', cursor:'col-resize' }} /></th>
                <th style={{ position: 'relative' }}>Finished At<div onMouseDown={(e) => startResize('finished', e)} style={{ position:'absolute', right:0, top:0, width:8, height:'100%', cursor:'col-resize' }} /></th>
                <th style={{ position: 'relative' }}>Duration<div onMouseDown={(e) => startResize('duration', e)} style={{ position:'absolute', right:0, top:0, width:8, height:'100%', cursor:'col-resize' }} /></th>
                <th style={{ position: 'relative' }}>Result<div onMouseDown={(e) => startResize('result', e)} style={{ position:'absolute', right:0, top:0, width:8, height:'100%', cursor:'col-resize' }} /></th>
              </tr>
            </thead>
            <tbody>
              {loading ? <tr><td colSpan={colCount}>Loading...</td></tr> : (queue.jobs?.length ? queue.jobs.flatMap((j) => {
                const durationText = formatJobDuration(computeJobDurationMs(j));
                const resultView = presentQueueJobResult(j);
                const reasonText = integrationJobReasonLabel(j);
                const isExpanded = expandedId === String(j.id);
                const detailMetrics = isExpanded ? buildQueueJobDetailMetrics(j) : [];
                const mainRow = (
                  <tr
                    key={String(j.id)}
                    style={{ borderBottom: isExpanded ? 'none' : '1px solid #334155', cursor: 'pointer' }}
                    onClick={() => setExpandedId(isExpanded ? null : String(j.id))}
                  >
                    <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', color: '#e2e8f0' }} title={String(j.id)}>{j.id}</td>
                    <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', color: '#e2e8f0' }}>{j.integration_name || j.integration_key || '-'}</td>
                    <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', color: '#e2e8f0' }}>{integrationJobDisplayName(j)}</td>
                    <td style={{ color: queueJobStateColor(j.state === 'fail' ? 'failed' : j.state), fontWeight: 700, textTransform: 'capitalize' }}>{j.state === 'fail' ? 'failed' : (j.state || '-')}{j.possibly_stuck ? ' ?' : ''}</td>
                    <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', color: '#cbd5e1' }}>{formatUserDateTime(j.queued_at || j.timestamp)}</td>
                    <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', color: '#cbd5e1' }}>{formatUserDateTime(j.started_at)}</td>
                    <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', color: '#cbd5e1' }}>{formatUserDateTime(j.finished_at)}</td>
                    <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', color: '#cbd5e1' }} title={durationText}>{durationText}</td>
                    <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', color: resultToneColor[resultView.tone] || '#cbd5e1', fontWeight: 600 }} title={resultView.title}>{resultView.text}</td>
                  </tr>
                );
                if (!isExpanded) return [mainRow];
                return [
                  mainRow,
                  <tr key={`${j.id}-detail`} style={{ borderBottom: '1px solid #334155', background: '#0b1220' }}>
                    <td colSpan={colCount} style={{ padding: 14, color: '#cbd5e1', fontSize: 12, lineHeight: 1.6 }}>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10 }}>
                        <div><b style={{ color: '#94a3b8' }}>Integration</b><div>{j.integration_name || j.integration_key || '—'}</div></div>
                        <div><b style={{ color: '#94a3b8' }}>Job name</b><div>{integrationJobDisplayName(j)}</div></div>
                        <div>
                          <b style={{ color: '#94a3b8' }}>Job ID</b>
                          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                            <span style={{ wordBreak: 'break-all' }}>{j.id}</span>
                            <button
                              type="button"
                              className={buttonClassName({ size: 'compact' })}
                              onClick={(e) => {
                                e.stopPropagation();
                                navigator.clipboard?.writeText(String(j.id)).catch(() => {});
                              }}
                            >
                              Copy
                            </button>
                          </div>
                        </div>
                        <div><b style={{ color: '#94a3b8' }}>State</b><div style={{ textTransform: 'capitalize' }}>{j.state === 'fail' ? 'failed' : (j.state || '—')}</div></div>
                        <div><b style={{ color: '#94a3b8' }}>Run mode</b><div>{formatQueueRunMode(j.run_mode || j.result?.run_mode)}</div></div>
                        <div><b style={{ color: '#94a3b8' }}>Trigger</b><div>{formatQueueTrigger(j.triggered_by)}</div></div>
                        <div><b style={{ color: '#94a3b8' }}>Queued</b><div>{formatUserDateTime(j.queued_at || j.timestamp)}</div></div>
                        <div><b style={{ color: '#94a3b8' }}>Started</b><div>{formatUserDateTime(j.started_at)}</div></div>
                        <div><b style={{ color: '#94a3b8' }}>Finished</b><div>{formatUserDateTime(j.finished_at)}</div></div>
                        <div><b style={{ color: '#94a3b8' }}>Duration</b><div>{durationText}</div></div>
                        <div><b style={{ color: '#94a3b8' }}>Result code</b><div>{j.result_code || j.result?.result_code || '—'}</div></div>
                        <div><b style={{ color: '#94a3b8' }}>Reason</b><div>{reasonText}</div></div>
                      </div>
                      {detailMetrics.length ? (
                        <div style={{ marginTop: 12 }}>
                          <b style={{ color: '#94a3b8' }}>Metrics</b>
                          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: 8, marginTop: 6 }}>
                            {detailMetrics.map((m) => (
                              <div key={m.label}><span style={{ color: '#64748b' }}>{m.label}:</span> {m.value}</div>
                            ))}
                          </div>
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ];
              }) : <tr><td colSpan={colCount} style={{ color: '#94a3b8' }}>No queued jobs</td></tr>)}
            </tbody>
          </table>
        </div>
        <div style={{ marginTop: 10, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
          <div style={{ color: '#94a3b8', fontSize: 13 }}>
            Page {queue.pagination?.page || page} / {queue.pagination?.total_pages || 1} · Total {queue.pagination?.total || 0}
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button disabled={(queue.pagination?.page || page) <= 1 || loading} onClick={() => setPage((p) => Math.max(1, p - 1))}>Prev</button>
            <button disabled={(queue.pagination?.page || page) >= (queue.pagination?.total_pages || 1) || loading} onClick={() => setPage((p) => p + 1)}>Next</button>
          </div>
        </div>
      </section>
    </AppShell>
  );
}

function CustomFeedModalSection({ title, first = false, children }) {
  return (
    <section style={{
      borderTop: first ? undefined : '1px solid #1e293b',
      paddingTop: first ? 0 : 16,
      marginTop: first ? 0 : 8
    }}>
      <h4 style={{
        margin: '0 0 12px',
        color: '#94a3b8',
        fontSize: 11,
        fontWeight: 700,
        textTransform: 'uppercase',
        letterSpacing: '0.04em'
      }}>
        {title}
      </h4>
      {children}
    </section>
  );
}

const CTF_FIELD_LABEL = { display: 'grid', gap: 6, marginBottom: 10 };
const CTF_INPUT_STYLE = {
  padding: '6px 8px',
  borderRadius: 6,
  border: '1px solid #475569',
  background: '#0f172a',
  color: '#e2e8f0',
  fontSize: 13,
  width: '100%'
};

function buildCustomFeedAuthPayload(draftAuth) {
  const t = draftAuth?.auth_type || 'none';
  if (t === 'none') return { auth_type: 'none' };
  if (t === 'bearer_token') {
    const token = String(draftAuth.token || '').trim();
    return token ? { auth_type: 'bearer_token', token } : { auth_type: 'bearer_token' };
  }
  if (t === 'api_key_header') {
    const headerName = String(draftAuth.header_name || '').trim();
    const headerValue = String(draftAuth.header_value || '').trim();
    const out = { auth_type: 'api_key_header', header_name: headerName };
    if (headerValue) out.header_value = headerValue;
    return out;
  }
  if (t === 'basic_auth') {
    const username = String(draftAuth.username || '').trim();
    const password = String(draftAuth.password || '').trim();
    const out = { auth_type: 'basic_auth', username };
    if (password) out.password = password;
    return out;
  }
  return { auth_type: 'none' };
}

function CustomFeedAuthSection({ draftAuth, onAuthChange, existingAuth, disabled }) {
  const t = draftAuth?.auth_type || 'none';
  const existing = existingAuth || {};

  function setAuthType(type) {
    onAuthChange({ auth_type: type });
  }

  const helpText = { color: '#64748b', fontSize: 11, marginTop: 2 };
  const configuredBadge = (
    <span style={{ color: '#86efac', fontSize: 11, marginLeft: 6 }}>configured</span>
  );

  return (
    <div>
      <label style={CTF_FIELD_LABEL}>
        <span style={{ color: '#94a3b8', fontSize: 12 }}>Auth Type</span>
        <select
          value={t}
          disabled={disabled}
          onChange={(e) => setAuthType(e.target.value)}
          style={CTF_INPUT_STYLE}
        >
          <option value="none">None</option>
          <option value="bearer_token">Bearer Token</option>
          <option value="api_key_header">API Key Header</option>
          <option value="basic_auth">Basic Auth</option>
        </select>
      </label>

      {t === 'bearer_token' && (
        <label style={CTF_FIELD_LABEL}>
          <span style={{ color: '#94a3b8', fontSize: 12 }}>
            Token
            {existing.auth_type === 'bearer_token' && existing.configured ? configuredBadge : null}
          </span>
          <input
            type="password"
            value={draftAuth.token || ''}
            disabled={disabled}
            onChange={(e) => onAuthChange({ ...draftAuth, token: e.target.value })}
            style={CTF_INPUT_STYLE}
            placeholder={existing.auth_type === 'bearer_token' && existing.configured ? `current: ${existing.masked_token || '****'}` : 'Enter bearer token'}
            autoComplete="new-password"
          />
          <span style={helpText}>Leave empty to keep existing token. Secrets are never shown again.</span>
        </label>
      )}

      {t === 'api_key_header' && (
        <>
          <label style={CTF_FIELD_LABEL}>
            <span style={{ color: '#94a3b8', fontSize: 12 }}>Header Name</span>
            <input
              type="text"
              value={draftAuth.header_name || ''}
              disabled={disabled}
              onChange={(e) => onAuthChange({ ...draftAuth, header_name: e.target.value })}
              style={CTF_INPUT_STYLE}
              placeholder="X-API-Key"
            />
          </label>
          <label style={CTF_FIELD_LABEL}>
            <span style={{ color: '#94a3b8', fontSize: 12 }}>
              Header Value
              {existing.auth_type === 'api_key_header' && existing.configured ? configuredBadge : null}
            </span>
            <input
              type="password"
              value={draftAuth.header_value || ''}
              disabled={disabled}
              onChange={(e) => onAuthChange({ ...draftAuth, header_value: e.target.value })}
              style={CTF_INPUT_STYLE}
              placeholder={existing.auth_type === 'api_key_header' && existing.configured ? `current: ${existing.masked_header_value || '****'}` : 'Enter header value'}
              autoComplete="new-password"
            />
            <span style={helpText}>Leave empty to keep existing value. Secrets are never shown again.</span>
          </label>
        </>
      )}

      {t === 'basic_auth' && (
        <>
          <label style={CTF_FIELD_LABEL}>
            <span style={{ color: '#94a3b8', fontSize: 12 }}>Username</span>
            <input
              type="text"
              value={draftAuth.username || ''}
              disabled={disabled}
              onChange={(e) => onAuthChange({ ...draftAuth, username: e.target.value })}
              style={CTF_INPUT_STYLE}
              placeholder="username"
              autoComplete="off"
            />
          </label>
          <label style={CTF_FIELD_LABEL}>
            <span style={{ color: '#94a3b8', fontSize: 12 }}>
              Password
              {existing.auth_type === 'basic_auth' && existing.password_configured ? configuredBadge : null}
            </span>
            <input
              type="password"
              value={draftAuth.password || ''}
              disabled={disabled}
              onChange={(e) => onAuthChange({ ...draftAuth, password: e.target.value })}
              style={CTF_INPUT_STYLE}
              placeholder={existing.auth_type === 'basic_auth' && existing.password_configured ? '(current password set)' : 'Enter password'}
              autoComplete="new-password"
            />
            <span style={helpText}>Leave empty to keep existing password. Secrets are never shown again.</span>
          </label>
        </>
      )}
    </div>
  );
}

function CustomFeedLifecycleFields({
  feedActive,
  feedUpdateMode = 'snapshot',
  draftCron,
  onCronChange,
  draftConfidence,
  onConfidenceChange,
  draftExpiration,
  onExpirationChange,
  onRequestActiveChange,
  disabled = false
}) {
  const exp = draftExpiration || defaultExpirationDraft();
  const showTtl = expirationShowsTtlDays(exp);
  const showGrace = expirationShowsGraceDays(exp);
  const expirationHint = expirationPolicyModeHint(exp.expiration_mode, feedUpdateMode);
  const state = feedStatePresentation(feedActive !== false);

  return (
    <div style={{ display: 'grid', gap: 10 }}>
      <div>
        <div style={{ color: '#94a3b8', marginBottom: 6, fontSize: 12 }}>Current state</div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
        <span style={{
          display: 'inline-block',
          padding: '2px 8px',
          borderRadius: 999,
          fontSize: 11,
          fontWeight: 700,
          color: state.color,
          background: state.bg,
          border: `1px solid ${state.border}`
        }}>
          {state.label}
        </span>
        {!disabled ? (
          <button
            type="button"
            {...feedActiveToggleButtonProps(feedActive !== false)}
            onClick={onRequestActiveChange}
          >
            {feedActive !== false ? 'Disable feed' : 'Enable feed'}
          </button>
        ) : null}
        </div>
      </div>

      <label style={CTF_FIELD_LABEL}>
        <span style={{ color: '#94a3b8', fontSize: 12 }}>Schedule</span>
        <select
          value={draftCron}
          onChange={(e) => onCronChange(e.target.value)}
          disabled={disabled}
          style={CTF_INPUT_STYLE}
        >
          {FEED_SCHEDULE_OPTIONS.map((opt) => (
            <option key={opt.cron} value={opt.cron}>{opt.label}</option>
          ))}
        </select>
        <FeedRunOnceScheduleHint cron={draftCron} />
      </label>

      <label style={CTF_FIELD_LABEL}>
        <span style={{ color: '#94a3b8', fontSize: 12 }}>Default confidence</span>
        <span style={{ color: '#64748b', fontSize: 11 }}>Inherited IOC confidence only; explicit overrides are unchanged.</span>
        <select
          value={draftConfidence || 'medium'}
          onChange={(e) => onConfidenceChange(e.target.value)}
          disabled={disabled}
          style={CTF_INPUT_STYLE}
        >
          {CONFIDENCE_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>{opt.label}</option>
          ))}
        </select>
      </label>

      <div style={{ display: 'grid', gap: 10 }}>
        <span style={{ color: '#94a3b8', fontSize: 12 }}>Expiration policy</span>
        <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <input
            type="checkbox"
            checked={exp.enabled}
            disabled={disabled}
            onChange={(e) => onExpirationChange({ ...exp, enabled: e.target.checked })}
          />
          <span style={{ color: '#e2e8f0', fontSize: 13 }}>Enable expiration</span>
        </label>
        <label style={CTF_FIELD_LABEL}>
          <span style={{ color: '#94a3b8', fontSize: 12 }}>Mode</span>
          <select
            value={exp.expiration_mode}
            disabled={disabled || !exp.enabled}
            onChange={(e) => onExpirationChange({ ...exp, expiration_mode: e.target.value })}
            style={CTF_INPUT_STYLE}
          >
            {EXPIRATION_MODE_OPTIONS.map((opt) => (
              <option
                key={opt.id}
                value={opt.id}
                disabled={expirationModeOptionDisabled(opt.id, feedUpdateMode)}
              >
                {opt.label}
              </option>
            ))}
          </select>
          {expirationHint ? (
            <span style={{ color: '#64748b', fontSize: 11, lineHeight: 1.5 }}>{expirationHint}</span>
          ) : null}
        </label>
        {showTtl ? (
          <label style={CTF_FIELD_LABEL}>
            <span style={{ color: '#94a3b8', fontSize: 12 }}>TTL days</span>
            <input
              type="number"
              min={1}
              value={exp.ttl_days}
              disabled={disabled}
              onChange={(e) => onExpirationChange({ ...exp, ttl_days: e.target.value })}
              style={CTF_INPUT_STYLE}
            />
          </label>
        ) : null}
        {showGrace ? (
          <label style={CTF_FIELD_LABEL}>
            <span style={{ color: '#94a3b8', fontSize: 12 }}>Grace days</span>
            <input
              type="number"
              min={1}
              value={exp.grace_days}
              disabled={disabled}
              onChange={(e) => onExpirationChange({ ...exp, grace_days: e.target.value })}
              style={CTF_INPUT_STYLE}
            />
          </label>
        ) : null}
        {exp.enabled ? (
          <div style={{ borderTop: '1px solid #1e293b', paddingTop: 10, marginTop: 2 }}>
            <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.04em' }}>IOC Type Overrides</div>
            <div style={{ color: '#64748b', fontSize: 11, marginBottom: 8 }}>
              Overrides take precedence over the feed default expiration policy.
            </div>
            <div style={{ display: 'grid', gap: 8 }}>
              {EXPIRATION_TYPE_OVERRIDE_TYPES.map((t) => {
                const ovr = (exp.type_overrides && exp.type_overrides[t.id]) || { mode: 'inherit', ttl_days: '' };
                const isFixed = ovr.mode === 'fixed_ttl';
                const setOverride = (patch) => onExpirationChange({
                  ...exp,
                  type_overrides: { ...(exp.type_overrides || {}), [t.id]: { ...ovr, ...patch } }
                });
                return (
                  <div key={t.id} style={{ display: 'grid', gridTemplateColumns: '70px 1fr 100px', gap: 6, alignItems: 'center' }}>
                    <span style={{ color: '#e2e8f0', fontSize: 13 }}>{t.label}</span>
                    <select
                      value={ovr.mode}
                      disabled={disabled}
                      onChange={(e) => setOverride({ mode: e.target.value })}
                      style={CTF_INPUT_STYLE}
                    >
                      {EXPIRATION_TYPE_OVERRIDE_MODES.map((m) => (
                        <option key={m.id} value={m.id}>{m.label}</option>
                      ))}
                    </select>
                    <input
                      type="number"
                      min={1}
                      placeholder="TTL days"
                      value={isFixed ? ovr.ttl_days : ''}
                      disabled={disabled || !isFixed}
                      onChange={(e) => setOverride({ ttl_days: e.target.value })}
                      style={{ ...CTF_INPUT_STYLE, opacity: isFixed ? 1 : 0.4 }}
                    />
                  </div>
                );
              })}
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}

function CustomThreatFeedsPage() {
  const { canWrite, isAdmin } = useSession();
  const canRunActions = canWrite;
  const [loading, setLoading] = useState(true);
  const [feeds, setFeeds] = useState([]);
  const [error, setError] = useState('');
  const [showModal, setShowModal] = useState(false);
  const [editingFeed, setEditingFeed] = useState(null);
  const [form, setForm] = useState({
    name: '', url: '', format: 'auto', ioc_type_mode: 'auto', fixed_ioc_type: 'domain', description: '', color: ''
  });
  const [formError, setFormError] = useState('');
  const [saving, setSaving] = useState(false);
  const [actionFeedId, setActionFeedId] = useState('');
  const [toast, setToast] = useState('');
  const [draftCron, setDraftCron] = useState('0 * * * *');
  const [draftConfidence, setDraftConfidence] = useState('medium');
  const [draftExpiration, setDraftExpiration] = useState(defaultExpirationDraft());
  const [editActive, setEditActive] = useState(true);
  const [togglingKeys, setTogglingKeys] = useState({});
  const [activeConfirm, setActiveConfirm] = useState(null);
  const [activeConfirmError, setActiveConfirmError] = useState('');
  const [purgeFeed, setPurgeFeed] = useState(null);
  const [showPurgeModal, setShowPurgeModal] = useState(false);
  const [editUrlMissing, setEditUrlMissing] = useState(false);
  const [deleteModal, setDeleteModal] = useState(null);
  const [deleteLoading, setDeleteLoading] = useState(false);
  const [draftAuth, setDraftAuth] = useState({ auth_type: 'none' });
  const loadFeedsGuardRef = useRef(null);
  if (loadFeedsGuardRef.current === null) loadFeedsGuardRef.current = createLatestOnly();
  const openEditGuardRef = useRef(null);
  if (openEditGuardRef.current === null) openEditGuardRef.current = createLatestOnly();

  const emptyForm = {
    name: '', url: '', format: 'auto', ioc_type_mode: 'auto', fixed_ioc_type: 'domain', description: '', color: ''
  };

  const emptyAuth = { auth_type: 'none' };

  async function loadFeeds() {
    const isStale = loadFeedsGuardRef.current.next();
    setLoading(true);
    setError('');
    try {
      const { data } = await api.get('/custom-threat-feeds');
      if (isStale()) return;
      setFeeds(data?.feeds || []);
    } catch (err) {
      if (isStale()) return;
      setFeeds([]);
      setError(apiErrorMessage(err, 'Failed to load Custom Threat Feeds'));
    } finally {
      if (!isStale()) setLoading(false);
    }
  }

  useEffect(() => { loadFeeds().catch(() => {}); }, []);

  function openCreate() {
    if (!isAdmin) return;
    setEditingFeed(null);
    setForm(emptyForm);
    setFormError('');
    setDraftCron('0 * * * *');
    setEditUrlMissing(false);
    setDraftAuth(emptyAuth);
    setShowModal(true);
  }

  async function openEdit(feed) {
    if (!isAdmin) return;
    const isStale = openEditGuardRef.current.next();
    setEditingFeed(feed);
    const currentUrl = String(feed.url_display || feed.url || '').trim();
    const urlMissing = !currentUrl || currentUrl === '[invalid-url]';
    setForm({
      name: feed.name || '',
      url: urlMissing ? '' : currentUrl,
      format: feed.format || 'auto',
      ioc_type_mode: feed.ioc_type_mode || 'auto',
      fixed_ioc_type: feed.fixed_ioc_type || 'domain',
      description: feed.description || '',
      color: feed.color || ''
    });
    setEditUrlMissing(urlMissing);
    setDraftCron(feed.schedule || '0 * * * *');
    setDraftConfidence(String(feed.default_confidence || 'medium').trim().toLowerCase());
    setDraftExpiration(defaultExpirationDraft(feed.expiration_policy));
    setEditActive(feed.active !== false);
    setDraftAuth({ auth_type: feed.auth?.auth_type || 'none' });
    setFormError('');
    setShowModal(true);
    const feedKey = feed.integration_key || feed.key;
    if (feedKey) {
      try {
        const { data } = await api.get(`/threat-feeds/${encodeURIComponent(feedKey)}/expiration-policy`);
        if (isStale()) return;
        setDraftExpiration(defaultExpirationDraft(data?.policy, data?.expiration_type_policies));
      } catch {
        if (isStale()) return;
        setDraftExpiration(defaultExpirationDraft(feed.expiration_policy));
      }
    }
  }

  async function saveFeed() {
    if (!isAdmin || saving) return;
    setSaving(true);
    setFormError('');
    try {
      const name = String(form.name || '').trim();
      if (!name) {
        setFormError('Name is required');
        setSaving(false);
        return;
      }
      if (!isSavableColor(form.color)) {
        setFormError('Badge color must be a hex value like #16a34a, or left blank.');
        setSaving(false);
        return;
      }
      if (editingFeed) {
        const url = String(form.url || '').trim();
        if (!url) {
          setFormError(editUrlMissing ? 'Current URL is not available. Enter a valid feed URL.' : 'Feed URL is required');
          setSaving(false);
          return;
        }
        const authPayload = buildCustomFeedAuthPayload(draftAuth);
        const payload = { ...form, name, url, auth: authPayload };
        await api.put(`/custom-threat-feeds/${encodeURIComponent(editingFeed.id)}`, payload);

        const feedKey = editingFeed.integration_key || editingFeed.key;
        const origSchedule = editingFeed.schedule || '0 * * * *';
        const origConfidence = String(editingFeed.default_confidence || 'medium').trim().toLowerCase();

        if (draftCron !== origSchedule) {
          await api.put(`/integrations/${encodeURIComponent(feedKey)}/schedule`, { schedule_cron: draftCron });
        }
        if (draftConfidence && draftConfidence !== origConfidence) {
          await api.patch(`/integrations/${encodeURIComponent(feedKey)}/default-confidence`, {
            default_confidence: draftConfidence
          });
        }
        const expPayload = buildExpirationFullPatchPayload(draftExpiration);
        await api.patch(`/threat-feeds/${encodeURIComponent(feedKey)}/expiration-policy`, expPayload);

        setShowModal(false);
        setEditingFeed(null);
        setToast('Custom Threat Feed updated');
      } else {
        const url = String(form.url || '').trim();
        if (!url) {
          setFormError('Feed URL is required');
          setSaving(false);
          return;
        }
        const authPayload = buildCustomFeedAuthPayload(draftAuth);
        await api.post('/custom-threat-feeds', { ...form, name, url, schedule_cron: draftCron, auth: authPayload });
        setShowModal(false);
        setToast('Custom Threat Feed created');
      }
      invalidateSourceColorCatalog();
      await loadFeeds();
    } catch (err) {
      setFormError(apiErrorMessage(err, editingFeed ? 'Failed to update Custom Threat Feed' : 'Failed to create Custom Threat Feed'));
    } finally {
      setSaving(false);
    }
  }

  async function confirmActiveChange() {
    if (!isAdmin || !activeConfirm) return;
    const { key, mode } = activeConfirm;
    const nextActive = mode === 'enable';
    if (togglingKeys[key]) return;
    setActiveConfirmError('');
    setTogglingKeys((prev) => ({ ...prev, [key]: true }));
    try {
      await api.patch(`/integrations/${encodeURIComponent(key)}/active`, { active: nextActive });
      setActiveConfirm(null);
      setEditActive(nextActive);
      setEditingFeed((prev) => (prev ? { ...prev, active: nextActive } : null));
      setToast(nextActive ? 'Feed enabled' : 'Feed disabled');
      await loadFeeds();
    } catch (err) {
      setActiveConfirmError(apiErrorMessage(err, 'Failed to update feed active state'));
    } finally {
      setTogglingKeys((prev) => ({ ...prev, [key]: false }));
    }
  }

  function openPurgeFromEdit() {
    if (!isAdmin || !editingFeed) return;
    setPurgeFeed({
      key: editingFeed.integration_key || editingFeed.key,
      name: editingFeed.name
    });
    setShowPurgeModal(true);
    setShowModal(false);
  }

  function requestActiveChange() {
    if (!isAdmin || !editingFeed) return;
    setActiveConfirmError('');
    setActiveConfirm({
      key: editingFeed.integration_key || editingFeed.key,
      name: editingFeed.name,
      mode: editActive ? 'disable' : 'enable'
    });
  }

  function closeActiveConfirm() {
    if (togglingKeys[activeConfirm?.key]) return;
    setActiveConfirm(null);
    setActiveConfirmError('');
  }

  async function runNowFeed(feed) {
    if (!canRunActions) return;
    setActionFeedId(feed.id);
    try {
      const { data } = await api.post(`/custom-threat-feeds/${encodeURIComponent(feed.id)}/sync`);
      setToast(data?.message || 'Custom threat feed run queued');
    } catch (err) {
      setToast(apiErrorMessage(err, 'Failed to queue feed run'));
    } finally {
      setActionFeedId('');
    }
  }

  async function openDeleteCheck(feed) {
    if (!isAdmin) return;
    setDeleteLoading(true);
    try {
      const { data: check } = await api.get(`/custom-threat-feeds/${encodeURIComponent(feed.id)}/delete-check`);
      setDeleteModal({ feed, check });
    } catch (err) {
      setToast(apiErrorMessage(err, 'Failed to check delete eligibility'));
    } finally {
      setDeleteLoading(false);
    }
  }

  async function confirmDelete() {
    if (!isAdmin || !deleteModal) return;
    setDeleteLoading(true);
    try {
      const { data } = await api.delete(`/custom-threat-feeds/${encodeURIComponent(deleteModal.feed.id)}`);
      setDeleteModal(null);
      const unlinkCount = data?.unlinked_published_feed_count;
      setToast(
        unlinkCount > 0
          ? `Custom threat feed deleted. Removed ${unlinkCount} Published Feed reference(s).`
          : 'Custom Threat Feed deleted'
      );
      await loadFeeds();
    } catch (err) {
      const msg = err?.response?.data?.message || apiErrorMessage(err, 'Failed to delete Custom Threat Feed');
      setToast(msg);
    } finally {
      setDeleteLoading(false);
    }
  }

  // Last Result tones reuse the shared Feeds palette; 'info' (running/queued) has
  // no built-in entry, so add a blue matching the built-in runtime accents.
  const RESULT_TONE_COLORS = { ...FEED_RESULT_TONE_COLORS, info: '#93c5fd' };

  const summaryCounts = summarizeCustomThreatFeeds(feeds);

  function renderStateBadge(feed) {
    const st = customFeedStatePresentation(feed);
    const style = st.kind === 'archived'
      ? { color: '#cbd5e1', bg: 'rgba(100,116,139,0.18)', border: '#64748b' }
      : feedStatePresentation(feed.active !== false);
    return (
      <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 999, fontSize: 11, fontWeight: 700, color: style.color, background: style.bg, border: `1px solid ${style.border}`, whiteSpace: 'nowrap' }}>
        {st.label}
      </span>
    );
  }

  return (
    <AppShell>
      <div className="page-content">
        <section className="integrations-feeds-page" style={{ border: '1px solid #334155', borderRadius: 12, background: '#111827', padding: 16, marginBottom: 14 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <div>
              <h2 style={{ marginTop: 0, marginBottom: 0, color: '#f1f5f9' }}>Custom Threat Feeds</h2>
              <p style={{ margin: '6px 0 0', color: '#94a3b8', fontSize: 13 }}>
                Sync IOCs from TI feed URLs (TXT/CSV).
              </p>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button type="button" onClick={() => loadFeeds().catch(() => {})}>Refresh</button>
              {isAdmin ? <button type="button" onClick={openCreate}>Add Custom Threat Feed</button> : null}
            </div>
          </div>

          {toast ? <div style={{ marginTop: 10, color: '#86efac' }}>{toast}</div> : null}
          {error ? <div style={{ marginTop: 10, color: '#fca5a5' }}>{error}</div> : null}

          {!loading && feeds.length > 0 ? (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: 10, marginTop: 14, marginBottom: 14 }}>
              <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
                <div style={{ fontSize: 11, color: '#94a3b8' }}>Total Feeds</div>
                <div style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0' }}>{summaryCounts.total}</div>
              </div>
              <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
                <div style={{ fontSize: 11, color: '#94a3b8' }}>Enabled</div>
                <div style={{ fontSize: 22, fontWeight: 700, color: '#86efac' }}>{summaryCounts.enabled}</div>
              </div>
              <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
                <div style={{ fontSize: 11, color: '#94a3b8' }}>Needs Attention</div>
                <div style={{ fontSize: 22, fontWeight: 700, color: summaryCounts.needs_attention > 0 ? '#fcd34d' : '#e2e8f0' }}>{summaryCounts.needs_attention}</div>
              </div>
              <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
                <div style={{ fontSize: 11, color: '#94a3b8' }}>Running / Queued</div>
                <div style={{ fontSize: 22, fontWeight: 700, color: summaryCounts.running_queued > 0 ? '#93c5fd' : '#e2e8f0' }}>{summaryCounts.running_queued}</div>
              </div>
            </div>
          ) : null}

          {loading ? <div style={{ color: '#94a3b8', marginTop: 12 }}>Loading…</div> : null}

          {!loading && feeds.length === 0 ? (
            <EmptyState
              title="No Custom Threat Feeds yet"
              description="Add a feed URL to start syncing IOCs on a schedule."
              ctaLabel="Add Custom Threat Feed"
              canWrite={isAdmin}
              onCta={openCreate}
            />
          ) : null}

          {!loading && feeds.length > 0 ? (
            <div className="integrations-feeds-table-scroll">
              <table className="ioc-table integrations-feeds-table" width="100%" cellPadding="8" style={{ borderCollapse: 'collapse', background: '#0f172a', fontSize: 12, fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace" }}>
                <colgroup>
                  <col className="integrations-feeds-col-feed" />
                  <col className="integrations-feeds-col-state" />
                  <col className="integrations-feeds-col-last-run" />
                  <col className="integrations-feeds-col-metrics" />
                  <col className="integrations-feeds-col-next-run" />
                  <col className="integrations-feeds-col-action" />
                </colgroup>
                <thead>
                  <tr style={{ textAlign: 'left', borderBottom: '1px solid #334155', background: '#1f2937', color: '#cbd5e1' }}>
                    <th>Feed</th>
                    <th>State</th>
                    <th>Last Run</th>
                    <th>Last Result</th>
                    <th>Schedule</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {feeds.map((feed) => {
                    const result = customFeedLastResultPresentation(feed);
                    const resultColor = RESULT_TONE_COLORS[result.tone] || RESULT_TONE_COLORS.neutral;
                    const metadataParts = customFeedMetadataParts(feed);
                    const lastRunAt = feed.last_run_finished_at || feed.last_success_at;
                    const isEnabled = feed.active !== false && !feed.archived_at;
                    return (
                      <tr key={feed.id} style={{ borderBottom: '1px solid #1e293b', opacity: isEnabled ? 1 : 0.78 }}>
                        <td className="integrations-feeds-feed-name" style={{ color: '#e2e8f0', fontWeight: 600 }}>
                          <span style={{ display: 'inline-flex', borderRadius: 999, padding: '2px 9px', fontSize: 12, fontWeight: 700, ...sourceColorBadgeStyle(feed.color || DEFAULT_SOURCE_COLOR) }}>{feed.name}</span>
                          {metadataParts.length ? (
                            <div title={metadataParts.join(' · ')} style={{ marginTop: 4, color: '#64748b', fontSize: 10, lineHeight: 1.4, overflowWrap: 'anywhere' }}>
                              {metadataParts.join(' · ')}
                            </div>
                          ) : null}
                        </td>
                        <td>{renderStateBadge(feed)}</td>
                        <td style={{ whiteSpace: 'nowrap', color: '#94a3b8', fontSize: 11 }} title={lastRunAt ? formatUserDateTime(lastRunAt) : 'No run yet'}>
                          {lastRunAt ? formatUserDateTime(lastRunAt) : '—'}
                        </td>
                        <td>
                          <div style={{ maxWidth: 280 }} title={result.title}>
                            <div style={{ color: resultColor, fontSize: 12, fontWeight: 650, lineHeight: 1.35, whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
                              {result.primary}
                            </div>
                          </div>
                        </td>
                        <td style={{ whiteSpace: 'nowrap', color: '#94a3b8', fontSize: 11 }}>{formatFeedScheduleLabel(feed.schedule)}</td>
                        <td className="integrations-feeds-action-cell">
                          <div className="integrations-feeds-action-buttons" style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-start' }}>
                            {canRunActions ? (
                              <button
                                type="button"
                                className={buttonClassName({ size: 'compact' })}
                                disabled={actionFeedId === feed.id || !feed.active}
                                onClick={() => runNowFeed(feed)}
                                title={!feed.active ? 'Enable the feed before running manually.' : undefined}
                              >
                                {actionFeedId === feed.id ? 'Queueing...' : 'Run now'}
                              </button>
                            ) : null}
                            {isAdmin ? (
                              <button type="button" className={buttonClassName({ size: 'compact' })} disabled={actionFeedId === feed.id} onClick={() => openEdit(feed).catch(() => {})}>
                                Edit
                              </button>
                            ) : null}
                            {isAdmin ? (
                              <button
                                type="button"
                                className={buttonClassName({ size: 'compact' })}
                                disabled={deleteLoading && deleteModal?.feed?.id === feed.id}
                                onClick={() => openDeleteCheck(feed).catch(() => {})}
                              >
                                {deleteLoading && deleteModal?.feed?.id === feed.id ? '...' : 'Delete'}
                              </button>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>

        {showModal ? (
          <ModalOverlay
            zIndex={1000}
            onClose={formModalOnClose({
              busy: saving,
              onClose: () => { setShowModal(false); setEditingFeed(null); }
            })}
          >
            <h3 style={{ margin: 0, marginBottom: 12, fontSize: 18, color: '#f1f5f9' }}>
              {editingFeed ? 'Edit Custom Threat Feed' : 'Add Custom Threat Feed'}
            </h3>
            {formError ? <p style={{ color: '#fca5a5', marginTop: 0 }}>{formError}</p> : null}

            <CustomFeedModalSection title="Source" first>
              <label style={CTF_FIELD_LABEL}>
                <span style={{ color: '#94a3b8', fontSize: 12 }}>Name</span>
                <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} style={CTF_INPUT_STYLE} />
              </label>
              <label style={CTF_FIELD_LABEL}>
                <span style={{ color: '#94a3b8', fontSize: 12 }}>Feed URL</span>
                <input
                  value={form.url}
                  onChange={(e) => {
                    setEditUrlMissing(false);
                    setForm({ ...form, url: e.target.value });
                  }}
                  style={{ ...CTF_INPUT_STYLE, fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace', overflowX: 'auto' }}
                  placeholder={editingFeed ? undefined : 'https://ti.example.com/feed.txt'}
                  required
                />
                {editingFeed ? (
                  editUrlMissing ? (
                    <span style={{ color: '#fcd34d', fontSize: 11 }}>Current URL is not available</span>
                  ) : (
                    <span style={{ color: '#64748b', fontSize: 11, lineHeight: 1.45 }}>
                      This is the full source URL used for this custom threat feed.
                    </span>
                  )
                ) : null}
              </label>
              <label style={CTF_FIELD_LABEL}>
                <span style={{ color: '#94a3b8', fontSize: 12 }}>Format</span>
                <select value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })} style={CTF_INPUT_STYLE}>
                  <option value="auto">auto</option>
                  <option value="txt">txt</option>
                  <option value="csv">csv</option>
                </select>
              </label>
              <label style={CTF_FIELD_LABEL}>
                <span style={{ color: '#94a3b8', fontSize: 12 }}>IOC type mode</span>
                <select value={form.ioc_type_mode} onChange={(e) => setForm({ ...form, ioc_type_mode: e.target.value })} style={CTF_INPUT_STYLE}>
                  <option value="auto">auto</option>
                  <option value="fixed">fixed</option>
                </select>
              </label>
              {form.ioc_type_mode === 'fixed' ? (
                <label style={CTF_FIELD_LABEL}>
                  <span style={{ color: '#94a3b8', fontSize: 12 }}>Fixed IOC type</span>
                  <select value={form.fixed_ioc_type} onChange={(e) => setForm({ ...form, fixed_ioc_type: e.target.value })} style={CTF_INPUT_STYLE}>
                    <option value="domain">domain</option>
                    <option value="ip">ip</option>
                    <option value="url">url</option>
                    <option value="file_hash">file_hash</option>
                  </select>
                </label>
              ) : null}
              <label style={CTF_FIELD_LABEL}>
                <span style={{ color: '#94a3b8', fontSize: 12 }}>Description</span>
                <textarea value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} style={{ ...CTF_INPUT_STYLE, minHeight: 72, resize: 'vertical' }} rows={3} />
              </label>
              <div style={CTF_FIELD_LABEL}>
                <span style={{ color: '#94a3b8', fontSize: 12 }}>Badge color</span>
                <SourceColorField
                  value={form.color}
                  onChange={(next) => setForm({ ...form, color: next })}
                  previewLabel={form.name || 'Feed'}
                  label=""
                  helper="Leave blank to use the default badge color."
                />
              </div>
            </CustomFeedModalSection>

            <CustomFeedModalSection title="Authentication">
              <CustomFeedAuthSection
                draftAuth={draftAuth}
                onAuthChange={setDraftAuth}
                existingAuth={editingFeed?.auth || null}
                disabled={saving}
              />
            </CustomFeedModalSection>

            <CustomFeedModalSection title={editingFeed ? 'Schedule & Lifecycle' : 'Schedule'}>
              {editingFeed ? (
                <>
                  <CustomFeedLifecycleFields
                    feedActive={editActive}
                    feedUpdateMode={editingFeed?.feed_update_mode || 'snapshot'}
                    draftCron={draftCron}
                    onCronChange={setDraftCron}
                    draftConfidence={draftConfidence}
                    onConfidenceChange={setDraftConfidence}
                    draftExpiration={draftExpiration}
                    onExpirationChange={setDraftExpiration}
                    onRequestActiveChange={requestActiveChange}
                  />
                  <div style={{ marginTop: 12 }}>
                    <button type="button" className={buttonClassName({ size: 'compact' })} onClick={openPurgeFromEdit}>
                      Purge feed data
                    </button>
                  </div>
                </>
              ) : (
                <label style={CTF_FIELD_LABEL}>
                  <span style={{ color: '#94a3b8', fontSize: 12 }}>Schedule</span>
                  <select value={draftCron} onChange={(e) => setDraftCron(e.target.value)} style={CTF_INPUT_STYLE}>
                    {FEED_SCHEDULE_OPTIONS.map((opt) => (
                      <option key={opt.cron} value={opt.cron}>{opt.label}</option>
                    ))}
                  </select>
                  <FeedRunOnceScheduleHint cron={draftCron} />
                </label>
              )}
            </CustomFeedModalSection>

            <div style={{
              marginTop: 16,
              paddingTop: 12,
              borderTop: '1px solid #334155',
              display: 'flex',
              justifyContent: 'flex-end',
              gap: 8
            }}>
              <button
                type="button"
                onClick={() => { setShowModal(false); setEditingFeed(null); }}
                disabled={saving}
                data-modal-cancel
              >
                Cancel
              </button>
              <button type="button" onClick={() => saveFeed().catch(() => {})} disabled={saving}>
                {saving ? 'Saving…' : 'Save'}
              </button>
            </div>
          </ModalOverlay>
        ) : null}

        {activeConfirm ? (
          <FeedActiveConfirmModal
            feed={activeConfirm}
            mode={activeConfirm.mode}
            loading={Boolean(togglingKeys[activeConfirm.key])}
            error={activeConfirmError}
            onCancel={closeActiveConfirm}
            onConfirm={() => confirmActiveChange().catch(() => {})}
          />
        ) : null}

        <FeedPurgeModal
          feed={purgeFeed}
          open={showPurgeModal && Boolean(purgeFeed)}
          onClose={() => { setShowPurgeModal(false); setPurgeFeed(null); }}
          onCompleted={(feedName) => {
            setToast(`Purge job started for ${feedName}.`);
            loadFeeds().catch(() => {});
          }}
        />

        {deleteModal ? (() => {
          const { feed, check } = deleteModal;
          const canDel = check.can_delete;
          const reason = check.reason;
          let title, body;
          if (!canDel) {
            if (reason === 'job_running_or_queued') {
              title = 'Cannot modify feed — jobs are active';
              body = 'Cannot modify this feed while jobs are queued or running. Please wait for the job to finish or clear the queued/running job before deleting or purging this feed.';
            } else if (reason === 'requires_purge') {
              title = 'Cannot delete — feed has active IOC data';
              body = `This feed has ${check.active_membership_count} active IOC membership(s). Purge the imported IOC data first, then delete the feed.${check.published_feed_dependency_count > 0 ? ` It is also linked to ${check.published_feed_dependency_count} published feed(s) — those links will be automatically cleaned up when you delete.` : ''}`;
            } else if (reason === 'requires_disable') {
              title = 'Cannot delete enabled feed';
              body = 'This feed has no active imported IOC data, but it is still enabled. Disable it before deleting.';
            } else {
              title = 'Cannot delete this feed';
              body = reason || 'Delete is not allowed for this feed.';
            }
          } else if (check.delete_mode === 'cleanup_delete') {
            title = 'Delete feed and remove from Published Feeds?';
            body = `This feed is linked to ${check.published_feed_dependency_count} published feed(s). Deleting will automatically remove this feed from those published feeds. This action cannot be undone.`;
          } else if (check.delete_mode === 'direct_delete') {
            title = 'Delete custom threat feed?';
            body = 'This feed has no successful runs and no imported IOC data. It will be permanently removed from the custom feed list.';
          } else {
            title = 'Delete custom threat feed?';
            body = 'This feed is disabled and has no active imported IOC memberships. It will be removed from the custom feed list. Audit and historical job records may remain.';
          }
          return (
            <ModalOverlay
              zIndex={1100}
              initialFocus="cancel"
              onClose={formModalOnClose({
                busy: deleteLoading,
                onClose: () => setDeleteModal(null)
              })}
            >
              <h3 style={{ margin: '0 0 10px', color: '#f1f5f9', fontSize: 16 }}>{title}</h3>
              <p style={{ margin: '0 0 6px', fontSize: 13, color: '#94a3b8' }}><b style={{ color: '#e2e8f0' }}>{feed.name}</b></p>
              <p style={{ margin: '0 0 16px', fontSize: 13, color: canDel ? '#e2e8f0' : '#fca5a5' }}>{body}</p>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '4px 16px', fontSize: 12, color: '#94a3b8', marginBottom: 18 }}>
                <span>Successful runs: <b style={{ color: '#e2e8f0' }}>{check.successful_run_count}</b></span>
                <span>Active IOC memberships: <b style={{ color: check.active_membership_count > 0 ? '#fca5a5' : '#86efac' }}>{check.active_membership_count}</b></span>
                <span>Historical memberships: <b style={{ color: '#e2e8f0' }}>{check.historical_membership_count}</b></span>
                <span>Queued/running jobs: <b style={{ color: check.queued_or_running_job_count > 0 ? '#fca5a5' : '#e2e8f0' }}>{check.queued_or_running_job_count}</b></span>
                <span>Published feed deps: <b style={{ color: check.published_feed_dependency_count > 0 ? '#fca5a5' : '#e2e8f0' }}>{check.published_feed_dependency_count}</b></span>
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                {canDel ? (
                  <button
                    type="button"
                    className={buttonClassName({ variant: 'dangerSolid', size: 'sm' })}
                    disabled={deleteLoading}
                    onClick={() => confirmDelete().catch(() => {})}
                  >
                    {deleteLoading
                      ? 'Deleting…'
                      : check.delete_mode === 'cleanup_delete'
                        ? 'Delete and remove from Published Feeds'
                        : 'Confirm delete'}
                  </button>
                ) : null}
                <button type="button" className={buttonClassName({ variant: 'secondary', size: 'sm' })} onClick={() => setDeleteModal(null)} disabled={deleteLoading} data-modal-cancel>
                  {canDel ? 'Cancel' : 'Close'}
                </button>
              </div>
            </ModalOverlay>
          );
        })() : null}

      </div>
    </AppShell>
  );
}

const FEED_WINDOW_OPTIONS = [
  { value: '1d', label: 'Last 1 day' },
  { value: '3d', label: 'Last 3 days' },
  { value: '7d', label: 'Last 1 week' },
  { value: 'all', label: 'All' }
];

const NON_IOC_INTEGRATION_KEYS = new Set(['asn_enrichment']);

function FeedIntegrationMultiSelect({ ui, options, value, onChange }) {
  const selected = Array.isArray(value) ? value : [];
  const linkBtn = {
    background: 'none',
    border: 'none',
    color: '#60a5fa',
    cursor: 'pointer',
    padding: 0,
    fontSize: 11,
    fontWeight: 600
  };

  const integrationOptions = options.filter((o) => o.type === 'integration');
  const customOptions = options.filter((o) => o.type === 'custom');
  const manualOptions = options.filter((o) => o.type === 'manual_source');
  const selectableKeys = options.filter((o) => o.selectable !== false).map((o) => o.key);

  function renderOption(o) {
    const alreadySelected = selected.includes(o.key);
    // Non-selectable items can still be unchecked if already selected (allow cleanup without re-enabling).
    const disabled = o.selectable === false && !alreadySelected;
    // display_name from backend is fully normalized — includes state suffix, no frontend duplication needed.
    const label = o.display_name || o.name || o.key;
    const isInactiveSelected = alreadySelected && o.selectable === false && !o.missing;
    return (
      <div key={o.key} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
        <label style={{ ...ui.checkLabel, display: 'flex', opacity: disabled ? 0.6 : (o.selectable === false ? 0.8 : 1) }}>
          <input
            type="checkbox"
            checked={alreadySelected}
            disabled={disabled}
            onChange={(e) => {
              const next = e.target.checked
                ? [...selected, o.key]
                : selected.filter((k) => k !== o.key);
              onChange(next);
            }}
          />
          <span>{label}</span>
        </label>
        {isInactiveSelected ? (
          <div style={{ marginLeft: 26, display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
            <span style={{ fontSize: 11, color: '#fbbf24', lineHeight: 1.45 }}>
              This source is disabled. Uncheck to remove this reference, then save.
            </span>
            <button
              type="button"
              style={{ ...linkBtn, fontSize: 10 }}
              onClick={() => onChange(selected.filter((k) => k !== o.key))}
            >
              Remove reference
            </button>
          </div>
        ) : null}
        {o.missing ? (
          <div style={{ marginLeft: 26, display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
            <span style={{ fontSize: 11, color: '#fbbf24', lineHeight: 1.45 }}>
              This source no longer exists. Save to remove it from this Published Feed.
            </span>
            <button
              type="button"
              style={{ ...linkBtn, fontSize: 10 }}
              onClick={() => onChange(selected.filter((k) => k !== o.key))}
            >
              Remove missing
            </button>
          </div>
        ) : null}
      </div>
    );
  }

  return (
    <div>
      {options.length ? (
        <div style={{ display: 'flex', gap: 12, marginBottom: 8 }}>
          <button type="button" style={linkBtn} onClick={() => onChange(selectableKeys)}>
            Select all
          </button>
          <button type="button" style={linkBtn} onClick={() => onChange([])}>
            Clear
          </button>
        </div>
      ) : null}
      <div style={{
        ...ui.input,
        padding: '8px 10px',
        maxHeight: 220,
        overflowY: 'auto',
        display: 'flex',
        flexDirection: 'column',
        gap: 10
      }}>
        {!options.length ? (
          <span style={{ fontSize: 13, color: '#64748b' }}>No source feeds available</span>
        ) : null}
        {integrationOptions.length ? (
          <div>
            <div style={{ fontSize: 11, fontWeight: 700, color: '#64748b', marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Integration Feeds
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {integrationOptions.map(renderOption)}
            </div>
          </div>
        ) : null}
        {customOptions.length ? (
          <div>
            <div style={{ fontSize: 11, fontWeight: 700, color: '#64748b', marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Custom Threat Feeds
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {customOptions.map(renderOption)}
            </div>
          </div>
        ) : null}
        {manualOptions.length ? (
          <div>
            <div style={{ fontSize: 11, fontWeight: 700, color: '#64748b', marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Manual IOC Sources
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {manualOptions.map(renderOption)}
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}

const FEED_IOC_TYPE_OPTIONS = ['ip', 'domain', 'url', 'hash', 'email'];

/** Fixed 5-value enum multi-select — chips + checkbox panel (matches ThreatActor pattern). */
function FeedIocTypeMultiSelect({ ui, value, onChange, errorId }) {
  const selected = Array.isArray(value) ? value.filter((t) => FEED_IOC_TYPE_OPTIONS.includes(t)) : [];
  const linkBtn = {
    background: 'none',
    border: 'none',
    color: '#60a5fa',
    cursor: 'pointer',
    padding: 0,
    fontSize: 11,
    fontWeight: 600
  };

  function toggle(type) {
    const set = new Set(selected);
    if (set.has(type)) set.delete(type);
    else set.add(type);
    onChange(FEED_IOC_TYPE_OPTIONS.filter((t) => set.has(t)));
  }

  return (
    <div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, minHeight: 28, marginBottom: 8 }} aria-live="polite">
        {selected.length ? selected.map((t) => (
          <span
            key={t}
            style={{
              fontSize: 12,
              padding: '2px 8px',
              borderRadius: 999,
              background: '#172554',
              border: '1px solid #334155',
              color: '#bfdbfe'
            }}
          >
            {t}
            <button
              type="button"
              onClick={() => toggle(t)}
              style={{ marginLeft: 6, border: 'none', background: 'transparent', color: '#94a3b8', cursor: 'pointer' }}
              aria-label={`Remove ${t}`}
            >
              ×
            </button>
          </span>
        )) : (
          <span style={{ color: '#94a3b8', fontSize: 13 }}>Select at least one IOC type</span>
        )}
      </div>
      <div style={{ display: 'flex', gap: 12, marginBottom: 8 }}>
        <button type="button" style={linkBtn} onClick={() => onChange([...FEED_IOC_TYPE_OPTIONS])}>
          Select all
        </button>
        <button type="button" style={linkBtn} onClick={() => onChange([])}>
          Clear all
        </button>
      </div>
      <div
        role="group"
        aria-label="IOC types"
        aria-describedby={errorId || undefined}
        style={{
          border: '1px solid #334155',
          borderRadius: 8,
          padding: 10,
          background: '#0f172a',
          display: 'grid',
          gap: 6
        }}
      >
        {FEED_IOC_TYPE_OPTIONS.map((t) => (
          <label key={t} style={{ ...ui.checkLabel, display: 'flex' }}>
            <input
              type="checkbox"
              checked={selected.includes(t)}
              onChange={() => toggle(t)}
            />
            <span>{t}</span>
          </label>
        ))}
      </div>
    </div>
  );
}

/** Compact list cell: chips when few; "domain, url +2" when cramped. */
function formatIocTypesSummary(types, maxVisible = 2) {
  const list = Array.isArray(types) ? types.filter(Boolean) : (types ? [types] : []);
  if (!list.length) return '—';
  if (list.length <= maxVisible) return list.join(', ');
  const shown = list.slice(0, maxVisible).join(', ');
  return `${shown} +${list.length - maxVisible}`;
}

const PUBLISHED_FEEDS_UI = {
  section: { border: '1px solid #334155', borderRadius: 12, background: '#111827', padding: 16 },
  pageTitle: { margin: 0, fontSize: 22, fontWeight: 700, color: '#f1f5f9' },
  formPanel: {
    marginBottom: 20,
    padding: 16,
    border: '1px solid #334155',
    borderRadius: 10,
    background: '#0f172a'
  },
  formTitle: { marginTop: 0, marginBottom: 14, fontSize: 16, fontWeight: 600, color: '#e2e8f0' },
  label: { display: 'block', fontSize: 12, fontWeight: 600, color: '#94a3b8', marginBottom: 6 },
  input: {
    width: '100%',
    padding: '10px 12px',
    borderRadius: 8,
    border: '1px solid #334155',
    background: '#020617',
    color: '#e2e8f0',
    fontSize: 14,
    boxSizing: 'border-box'
  },
  select: {
    width: '100%',
    padding: '10px 12px',
    borderRadius: 8,
    border: '1px solid #334155',
    background: '#020617',
    color: '#e2e8f0',
    fontSize: 14,
    boxSizing: 'border-box',
    cursor: 'pointer'
  },
  textarea: {
    width: '100%',
    padding: '10px 12px',
    borderRadius: 8,
    border: '1px solid #334155',
    background: '#020617',
    color: '#e2e8f0',
    fontSize: 14,
    boxSizing: 'border-box',
    minHeight: 72,
    resize: 'vertical'
  },
  helper: { display: 'block', fontSize: 11, color: '#94a3b8', marginTop: 4, lineHeight: 1.45 },
  checkRow: { display: 'flex', flexWrap: 'wrap', gap: 16, marginTop: 10 },
  checkLabel: { display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: '#cbd5e1', cursor: 'pointer' },
  btn: {
    padding: '8px 14px',
    borderRadius: 8,
    border: '1px solid #475569',
    background: '#1f2937',
    color: '#e2e8f0',
    fontSize: 13,
    fontWeight: 600,
    cursor: 'pointer',
    minHeight: 36,
    lineHeight: 1.2,
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    boxSizing: 'border-box'
  },
  /* Compact table-row actions — same shell, denser metrics */
  btnCompact: {
    padding: '5px 10px',
    borderRadius: 8,
    border: '1px solid #475569',
    background: '#1f2937',
    color: '#e2e8f0',
    fontSize: 12,
    fontWeight: 600,
    cursor: 'pointer',
    minHeight: 30,
    lineHeight: 1.2,
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    boxSizing: 'border-box'
  },
  /* Legacy aliases — identical shell (no color variants) */
  btnPrimary: {
    padding: '8px 14px',
    borderRadius: 8,
    border: '1px solid #475569',
    background: '#1f2937',
    color: '#e2e8f0',
    fontSize: 13,
    fontWeight: 600,
    cursor: 'pointer',
    minHeight: 36,
    lineHeight: 1.2,
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    boxSizing: 'border-box'
  },
  btnDanger: {
    padding: '8px 14px',
    borderRadius: 8,
    border: '1px solid #475569',
    background: '#1f2937',
    color: '#e2e8f0',
    fontSize: 13,
    fontWeight: 600,
    cursor: 'pointer',
    minHeight: 36,
    lineHeight: 1.2,
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    boxSizing: 'border-box'
  },
  btnDangerSolid: {
    padding: '8px 14px',
    borderRadius: 8,
    border: '1px solid #475569',
    background: '#1f2937',
    color: '#e2e8f0',
    fontSize: 13,
    fontWeight: 600,
    cursor: 'pointer',
    minHeight: 36,
    lineHeight: 1.2,
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    boxSizing: 'border-box'
  },
  thead: { textAlign: 'left', borderBottom: '1px solid #334155', background: '#0f172a' },
  th: {
    padding: '10px 8px',
    color: '#94a3b8',
    fontSize: 11,
    fontWeight: 700,
    textTransform: 'uppercase',
    letterSpacing: '0.05em'
  },
  tr: { borderBottom: '1px solid #1e293b' },
  td: { padding: '10px 8px', color: '#e2e8f0', verticalAlign: 'middle' },
  expandCell: { background: '#0f172a', padding: 12, borderTop: '1px solid #334155' },
  linkBtn: { background: 'none', border: 'none', padding: 0, cursor: 'pointer', fontWeight: 600, color: '#93c5fd' },
  muted: { color: '#64748b' },
  modal: {
    width: 560,
    maxWidth: '96vw',
    background: 'linear-gradient(180deg, #111827 0%, #0f172a 100%)',
    borderRadius: 12,
    padding: 20,
    border: '1px solid #334155',
    color: '#e2e8f0',
    boxShadow: '0 24px 60px rgba(2,6,23,0.55)'
  },
  pageSub: { margin: '0 0 16px', fontSize: 14, color: '#94a3b8', lineHeight: 1.55, maxWidth: 720 },
  formModal: {
    width: 'min(720px, 96vw)',
    maxHeight: '90vh',
    overflowY: 'auto',
    background: 'linear-gradient(180deg, #111827 0%, #0f172a 100%)',
    borderRadius: 12,
    padding: 24,
    border: '1px solid #334155',
    color: '#e2e8f0',
    boxShadow: '0 24px 60px rgba(2,6,23,0.55)'
  },
  sectionHeading: {
    fontSize: 12,
    fontWeight: 700,
    color: '#94a3b8',
    textTransform: 'uppercase',
    letterSpacing: '0.06em',
    margin: '0 0 12px',
    paddingBottom: 8,
    borderBottom: '1px solid #1e293b'
  },
  banner: {
    marginBottom: 16,
    padding: '12px 14px',
    borderRadius: 8,
    border: '1px solid #1d4ed8',
    background: 'rgba(37, 99, 235, 0.12)',
    color: '#bfdbfe',
    fontSize: 13,
    lineHeight: 1.5
  },
  badge: (on) => ({
    display: 'inline-block',
    marginLeft: 8,
    padding: '2px 8px',
    borderRadius: 999,
    fontSize: 10,
    fontWeight: 700,
    textTransform: 'uppercase',
    background: on ? 'rgba(34, 197, 94, 0.15)' : 'rgba(148, 163, 184, 0.15)',
    color: on ? '#86efac' : '#94a3b8',
    border: `1px solid ${on ? '#166534' : '#475569'}`
  }),
  modalSub: { fontSize: 13, color: '#94a3b8', margin: '0 0 12px', lineHeight: 1.5 },
  code: {
    display: 'block',
    wordBreak: 'break-all',
    padding: 10,
    background: '#020617',
    border: '1px solid #334155',
    borderRadius: 6,
    fontSize: 12,
    color: '#cbd5e1'
  }
};

// Standard Published Feed pull URL. Replace {API_KEY} with a Published Feed type key.
function publishedFeedUrlTemplate(slug, format = null) {
  const s = slug || '{slug}';
  const base = `${window.location.origin}/api/published-feeds/${s}?api_key={API_KEY}`;
  return format ? `${base}&format=${format}` : base;
}

function FeedFormField({
  ui,
  label,
  helper,
  error,
  required = false,
  children,
  fullWidth = false,
  fieldId
}) {
  const autoId = React.useId();
  const ids = feedFieldDomIds(fieldId || autoId);
  const helperId = helper ? ids.helperId : undefined;
  const errorId = error ? ids.errorId : undefined;
  const controlId = ids.fieldId;

  let control = children;
  if (React.isValidElement(children)) {
    control = React.cloneElement(children, {
      id: children.props.id || controlId,
      'aria-invalid': error ? true : children.props['aria-invalid'],
      'aria-required': required ? true : children.props['aria-required'],
      'aria-describedby': mergeAriaDescribedBy({
        helperId,
        errorId,
        existing: children.props['aria-describedby']
      })
    });
  }

  return (
    <div
      className="feed-form-field"
      style={{
        ...(fullWidth ? { gridColumn: '1 / -1' } : null),
        // Stacked full-width fields need gap; grid sections already provide gap.
        ...(fullWidth ? { marginBottom: 12 } : null)
      }}
    >
      <label htmlFor={controlId} style={ui.label}>
        {label}
        {required ? <span aria-hidden="true"> *</span> : null}
      </label>
      {control}
      {helper ? <span id={helperId} style={ui.helper}>{helper}</span> : null}
      {error ? (
        <span
          id={errorId}
          role="alert"
          style={{ display: 'block', marginTop: 4, fontSize: 12, color: '#fca5a5', lineHeight: 1.45 }}
        >
          {error}
        </span>
      ) : null}
    </div>
  );
}

function FeedFormSection({ title, children, headerRight = null }) {
  const ui = PUBLISHED_FEEDS_UI;
  return (
    <div style={{ marginBottom: 22 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
        <h4 style={ui.sectionHeading}>{title}</h4>
        {headerRight}
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12 }}>
        {children}
      </div>
    </div>
  );
}

// Shared IOC Search DSL syntax reference. Rendered by both the IOC List search box and
// the Published Feed Advanced Query editor so the documented syntax stays in one place.
function SearchDslSyntaxHelpBody() {
  return (
    <>
      <p><b>Fields:</b> ioc, type, tag, source, classification, threat_actor, malware_family (alias: malware), source_threat_actor, source_malware_family, report_id, related_entity, entity_type, status, confidence, md5, sha1, sha256, imphash, tlsh, ssdeep, first_seen, last_seen, created_at (alias: imported_at)</p>
      <p><b>Text operators:</b> contains, equals, not_equals, starts_with, ends_with, not_contains</p>
      <p><b>List operators:</b> in, not_in</p>
      <p><b>Date operators:</b> before, after, between. Values are <code>&quot;YYYY-MM-DD&quot;</code>, <code>&quot;YYYY-MM-DD HH:MM:SS&quot;</code>, ISO-8601 with offset, or relative <code>&quot;now-N&quot;</code> + unit <code>m</code>/<code>h</code>/<code>d</code>/<code>w</code> (e.g. <code>&quot;now-5d&quot;</code>). Relative values are re-evaluated every time the query runs — in a Published Feed the window rolls forward on each regeneration.</p>
      <p><b>Imported vs seen:</b> <code>imported_at</code> (= <code>created_at</code>) is when the IOC was first imported into TalonHound; <code>first_seen</code>/<code>last_seen</code> are source observation times. <code>imported_at after &quot;now-5d&quot;</code> = first imported into TalonHound within the rolling last 5 days (exactly 5 days old is excluded).</p>
      <p><b>Hash fields (equals only):</b> exact <code>md5</code>, <code>sha1</code>, <code>sha256</code> lookup across direct hash IOCs and file-artifact known hashes, resolved to the canonical file-hash IOC. Examples: <code>sha256 equals &quot;dd55…a347e6&quot;</code>, <code>md5 equals &quot;20945449fd11203d79ea5d0d29bf1e22&quot;</code>.</p>
      <p><b>IOC Type vs file attributes:</b> <code>type</code> filters true IOC identity types only (<code>ip</code>, <code>ipv6</code>, <code>domain</code>, <code>url</code>, <code>md5</code>, <code>sha1</code>, <code>sha256</code>). <code>imphash</code>/<code>tlsh</code>/<code>ssdeep</code> are file-artifact attributes, not IOC types — search them with their own fields, not with <code>type</code>.</p>
      <p><b>File attribute fields (equals only):</b> exact <code>imphash</code>, <code>tlsh</code>, <code>ssdeep</code> lookup on file-artifact attributes, resolved to the artifact&apos;s canonical file-hash IOC. Examples: <code>imphash equals &quot;f34d5f2d4577ed6d9ceec516c1f5a744&quot;</code>, <code>ssdeep equals &quot;3072:Etd/dEZOS3hE0E9rycyje:M4OS3C3yj&quot;</code> (ssdeep must be quoted).</p>
      <p><b>Logical:</b> AND, OR, NOT, ( )</p>
      <p><b>Source:</b> matches the list Source badge (feed/manual display name) or the canonical source identifier. Examples: <code>source contains &quot;Siber&quot;</code>, <code>source contains &quot;USOM&quot;</code>, <code>source equals &quot;USOM:TR-CERT&quot;</code>.</p>
      <pre style={{ background: '#111827', padding: 10, borderRadius: 8, overflowX: 'auto', color: '#93c5fd' }}>{`ioc contains "example.com"
ioc contains "example" AND tag contains "mirai"
type in ("domain", "url") AND status equals "active"
(source contains "USOM" OR source contains "URLHaus") AND confidence equals "high"
source equals "USOM:TR-CERT"
last_seen after "2026-07-01"
first_seen between "2026-07-01" AND "2026-07-22"
imported_at after "now-5d"
ioc contains "raw.githubusercontent.com" AND imported_at after "now-5d"
tag equals "mirai" AND tag equals "botnet"
md5 equals "20945449fd11203d79ea5d0d29bf1e22"
sha256 equals "dd55cbafbf914c8bb7eee34acfc65876d96b21de2ba8f320737cf8d280a347e6"
imphash equals "f34d5f2d4577ed6d9ceec516c1f5a744"
ssdeep equals "3072:Etd/dEZOS3hE0E9rycyje:M4OS3C3yj"`}</pre>
    </>
  );
}

function PublishedFeedsPage() {
  const { canWrite } = useSession();
  const requestConfirm = useAppConfirm();
  const feedback = useAppFeedback();
  const [loading, setLoading] = useState(true);
  const [feeds, setFeeds] = useState([]);
  const [sourceFeeds, setSourceFeeds] = useState([]);
  const [showFormModal, setShowFormModal] = useState(false);
  const [editing, setEditing] = useState(null);
  const [regenerating, setRegenerating] = useState({});
  const [urlTemplateFeed, setUrlTemplateFeed] = useState(null);
  const [formError, setFormError] = useState('');
  const [feedSyntaxHelpOpen, setFeedSyntaxHelpOpen] = useState(false);
  const [form, setForm] = useState(emptyFeedForm);
  const [saving, setSaving] = useState(false);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewResult, setPreviewResult] = useState(null);
  const loadFeedsGuardRef = useRef(null);
  if (loadFeedsGuardRef.current === null) loadFeedsGuardRef.current = createLatestOnly();

  async function loadFeeds() {
    const isStale = loadFeedsGuardRef.current.next();
    setLoading(true);
    try {
      const { data } = await api.get('/published-feeds');
      if (isStale()) return;
      setFeeds(data?.feeds || []);
    } catch {
      if (isStale()) return;
      setFeeds([]);
    } finally {
      if (!isStale()) setLoading(false);
    }
  }

  async function loadSourceFeeds(selectedKeys = []) {
    try {
      const params = selectedKeys.length ? { selected_keys: selectedKeys.join(',') } : {};
      const { data } = await api.get('/published-feeds/source-options', { params });
      setSourceFeeds(Array.isArray(data?.sources) ? data.sources : []);
    } catch {
      setSourceFeeds([]);
    }
  }

  useEffect(() => {
    loadFeeds().catch(() => {});
    loadSourceFeeds().catch(() => {});
  }, []);

  function closeFormModal() {
    setShowFormModal(false);
    setEditing(null);
    setFormError('');
  }

  function openCreateForm() {
    setEditing(null);
    setFormError('');
    setFeedSyntaxHelpOpen(false);
    setPreviewResult(null);
    setForm(emptyFeedForm());
    loadSourceFeeds([]).catch(() => {});
    setShowFormModal(true);
  }

  async function openEditForm(feed) {
    // Open in the feed's persisted mode; never silently convert one mode into the other.
    // Fetch the full definition so curated_ioc_public_ids are available when editing.
    setEditing(feed);
    setFormError('');
    setFeedSyntaxHelpOpen(false);
    setPreviewResult(null);
    let full = feed;
    try {
      const { data } = await api.get(`/published-feeds/${feed.id}`);
      if (data?.feed) full = data.feed;
    } catch {
      // Fall back to the list row.
    }
    setEditing(full);
    setForm(feedToForm(full));
    loadSourceFeeds(Array.isArray(full.include_feed_keys) ? full.include_feed_keys : []).catch(() => {});
    setShowFormModal(true);
  }

  async function previewFeedDefinition() {
    if (!canWrite || previewBusy) return;
    setPreviewBusy(true);
    setPreviewResult(null);
    setFormError('');
    try {
      const payload = buildFeedPayload(form);
      const { data } = await api.post('/published-feeds/preview', payload);
      setPreviewResult(data);
    } catch (err) {
      setFormError(err.response?.data?.message || 'Failed to preview membership');
    } finally {
      setPreviewBusy(false);
    }
  }

  async function saveFeed(e) {
    e.preventDefault();
    if (!canWrite || saving) return;
    const validationError = validateFeedForm(form);
    if (validationError) {
      setFormError(validationError);
      return;
    }
    const payload = buildFeedPayload(form);
    setFormError('');
    setSaving(true);
    try {
      if (editing?.id) {
        await api.patch(`/published-feeds/${editing.id}`, payload);
        closeFormModal();
        await loadFeeds();
      } else {
        const { data } = await api.post('/published-feeds', payload);
        const created = data?.feed;
        closeFormModal();
        await loadFeeds();
        // Feed URL is generated automatically from the slug; show its template.
        if (created?.slug) setUrlTemplateFeed(created);
      }
    } catch (err) {
      setFormError(err.response?.data?.message || 'Failed to save feed');
    } finally {
      setSaving(false);
    }
  }

  async function deleteFeed(id) {
    if (!canWrite) return;
    const ok = await requestConfirm({
      title: 'Delete published feed?',
      description: 'Delete this published feed?',
      variant: 'danger',
      confirmLabel: 'Delete'
    });
    if (!ok) return;
    try {
      await api.delete(`/published-feeds/${id}`);
      await loadFeeds();
    } catch {
      feedback.error('Failed to delete feed');
    }
  }

  async function regenerateFeed(id) {
    if (!canWrite || regenerating[id]) return;
    setRegenerating((p) => ({ ...p, [id]: true }));
    try {
      await api.post(`/published-feeds/${id}/regenerate`);
      await loadFeeds();
    } catch {
      feedback.error('Regenerate failed');
    } finally {
      setRegenerating((p) => ({ ...p, [id]: false }));
    }
  }

  const windowLabel = (w) => FEED_WINDOW_OPTIONS.find((o) => o.value === w)?.label || w;
  const ui = PUBLISHED_FEEDS_UI;

  return (
    <AppShell>
      <section className="published-feeds-page" style={ui.section}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, marginBottom: 8, flexWrap: 'wrap' }}>
          <div>
            <h2 style={ui.pageTitle}>Published Feeds</h2>
          </div>
          <div style={{ display: 'flex', gap: 8, flexShrink: 0 }}>
            <button type="button" style={ui.btn} onClick={() => loadFeeds().catch(() => {})}>Refresh</button>
            {canWrite ? <button type="button" style={ui.btnPrimary} onClick={openCreateForm}>Create Feed</button> : null}
          </div>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table className="ioc-table published-feeds-table" width="100%" cellPadding="8" style={{ borderCollapse: 'collapse', fontSize: 13, background: 'transparent' }}>
            <thead>
              <tr style={ui.thead}>
                <th style={ui.th}>Name</th>
                <th style={ui.th}>IOC Type</th>
                <th style={ui.th}>Window</th>
                <th style={ui.th}>Max Items</th>
                <th style={ui.th}>Last Generated</th>
                <th style={ui.th}>Status</th>
                <th style={ui.th}>Items</th>
                <th style={ui.th}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr style={ui.tr}><td colSpan={8} style={ui.td}>Loading...</td></tr>
              ) : feeds.length ? feeds.map((f) => (
                <tr key={f.id} style={ui.tr}>
                    <td style={ui.td}>
                      <span style={{ fontWeight: 600 }}>{f.name}</span>
                      {!f.enabled ? <span style={ui.badge(false)}>disabled</span> : null}
                      {normalizeFeedFormats(f.formats || (f.format ? [f.format] : ['txt'])).map((fmt) => (
                        <span
                          key={fmt}
                          style={{
                            ...ui.badge(true),
                            marginLeft: 6,
                            background: fmt === 'stix'
                              ? 'rgba(16, 185, 129, 0.15)'
                              : fmt === 'json' ? 'rgba(168, 85, 247, 0.15)' : 'rgba(59, 130, 246, 0.15)',
                            color: fmt === 'stix'
                              ? '#6ee7b7'
                              : fmt === 'json' ? '#d8b4fe' : '#93c5fd',
                            border: `1px solid ${fmt === 'stix' ? '#047857' : fmt === 'json' ? '#6b21a8' : '#1e40af'}`
                          }}
                        >
                          {fmt}
                        </span>
                      ))}
                      {f.last_error ? <div style={{ color: '#fca5a5', fontSize: 11, marginTop: 4 }}>Last error: {f.last_error}</div> : null}
                    </td>
                    <td style={ui.td} title={(Array.isArray(f.ioc_types) ? f.ioc_types : [f.ioc_type]).filter(Boolean).join(', ')}>
                      {f.filter_mode === 'query'
                        ? 'Dynamic query'
                        : f.filter_mode === 'curated'
                          ? `Curated${f.curated_ioc_count != null ? ` (${f.curated_ioc_count})` : ''}`
                          : formatIocTypesSummary(f.ioc_types || f.ioc_type)}
                    </td>
                    <td style={ui.td}>{windowLabel(f.time_window)}</td>
                    <td style={ui.td}>{f.max_items ?? '—'}</td>
                    <td style={ui.td}>{formatUserDateTime(f.last_generated_at)}</td>
                    <td style={{
                      ...ui.td,
                      color: f.last_status === 'success' ? '#86efac'
                        : f.last_status === 'failed' ? '#fca5a5'
                        : f.last_status === 'processing' ? '#93c5fd'
                        : '#fcd34d',
                      fontWeight: 600
                    }}>
                      {f.last_status === 'processing' ? 'Generating' : (f.last_status || '—')}
                      {f.last_status === 'processing' && f.last_generated_at ? (
                        <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 500, marginTop: 4 }}>
                          Last successful: {formatUserDateTime(f.last_generated_at)}
                        </div>
                      ) : null}
                    </td>
                    <td style={ui.td}>{f.last_item_count ?? '—'}</td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>
                      {canWrite ? (
                        <button type="button" style={ui.btnCompact} onClick={() => openEditForm(f)}>Edit</button>
                      ) : null}
                      {canWrite ? (
                        <button type="button" style={{ ...ui.btnCompact, marginLeft: 6 }} disabled={regenerating[f.id]} onClick={() => regenerateFeed(f.id)}>
                          {regenerating[f.id] ? '...' : 'Regenerate'}
                        </button>
                      ) : null}
                      {canWrite ? (
                        <button type="button" style={{ ...ui.btnCompact, marginLeft: 6 }} onClick={() => deleteFeed(f.id)}>Delete</button>
                      ) : null}
                      <button type="button" style={{ ...ui.btnCompact, marginLeft: 6 }} onClick={() => setUrlTemplateFeed(f)}>URL</button>
                    </td>
                  </tr>
              )) : (
                <tr>
                  <td colSpan={8} style={{ ...ui.td, padding: 0 }}>
                    <EmptyState
                      title="No published feeds yet"
                      description="Create a feed to publish filtered IOC snapshots for internal security products."
                      ctaLabel="Create Feed"
                      canWrite={canWrite}
                      onCta={openCreateForm}
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {showFormModal ? (
        <ModalOverlay
          zIndex={1000}
          onClose={formModalOnClose({ busy: false, onClose: closeFormModal })}
        >
          <h3 style={{ ...ui.formTitle, fontSize: 18, marginBottom: 6 }}>
            {editing ? 'Edit Published Feed' : 'Create Published Feed'}
          </h3>
          <p style={ui.modalSub}>
            {editing
              ? 'Update filters and delivery settings. Regenerate snapshots after changing filters.'
              : 'Create a filtered IOC snapshot feed. Its pull URL is generated automatically from the feed name — pull it with any Published Feed API key.'}
          </p>
          {!editing ? (
            <p style={{ ...ui.modalSub, marginTop: -6 }}>
              Choose the IOC type, filters, Window, and delivery limits. The feed URL template is shown after creation.
            </p>
          ) : null}

          <form onSubmit={saveFeed}>
            {formError ? <p style={{ color: '#fca5a5', marginTop: 0 }}>{formError}</p> : null}
            <FeedFormSection title="Basic">
              <FeedFormField ui={ui} label="Name">
                <input required value={form.name} onChange={(e) => setForm((x) => ({ ...x, name: e.target.value }))} style={ui.input} />
              </FeedFormField>
              <FeedFormField ui={ui} label="Enabled">
                <label style={ui.checkLabel}>
                  <input type="checkbox" checked={form.enabled} onChange={(e) => setForm((x) => ({ ...x, enabled: e.target.checked }))} />
                  Feed is active
                </label>
              </FeedFormField>
              <FeedFormField ui={ui} label="Description" fullWidth>
                <textarea value={form.description} onChange={(e) => setForm((x) => ({ ...x, description: e.target.value }))} style={ui.textarea} rows={2} />
              </FeedFormField>
            </FeedFormSection>

            <FeedFormSection
              title="Feed content"
              headerRight={(
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                  <span style={{ color: '#94a3b8', fontSize: 12 }}>Mode: {filterModeLabel(form.filter_mode)}</span>
                  {[
                    { v: 'basic', label: 'Basic' },
                    { v: 'query', label: 'Dynamic query' },
                    { v: 'curated', label: 'Curated' }
                  ].map((opt) => (
                    <button
                      key={opt.v}
                      type="button"
                      style={{
                        ...ui.btn,
                        ...(form.filter_mode === opt.v
                          ? { borderColor: '#38bdf8', color: '#e0f2fe' }
                          : {})
                      }}
                      onClick={() => setForm((x) => setFeedFilterMode(x, opt.v))}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              )}
            >
              {form.filter_mode === 'query' ? (
                <FeedFormField
                  ui={ui}
                  label="Query"
                  helper="Define the feed contents using the same query syntax as the IOC List search. Only this query determines the feed's base IOCs; Basic Filters do not apply."
                  fullWidth
                >
                  <textarea
                    value={form.advanced_query}
                    onChange={(e) => setForm((x) => ({ ...x, advanced_query: e.target.value }))}
                    style={{ ...ui.textarea, fontFamily: 'monospace' }}
                    rows={4}
                    placeholder={'type equals "domain" AND source contains "USOM" AND confidence equals "high"'}
                    spellCheck={false}
                  />
                  <div style={{ marginTop: 6 }}>
                    <button type="button" style={ui.btn} onClick={() => setFeedSyntaxHelpOpen((v) => !v)}>
                      {feedSyntaxHelpOpen ? 'Hide Syntax Help' : 'Syntax Help'}
                    </button>
                  </div>
                  {feedSyntaxHelpOpen ? (
                    <div style={{ marginTop: 10, padding: 12, border: '1px solid #334155', borderRadius: 10, background: '#0b1120', color: '#cbd5e1', fontSize: 13, lineHeight: 1.6 }}>
                      <SearchDslSyntaxHelpBody />
                    </div>
                  ) : null}
                </FeedFormField>
              ) : form.filter_mode === 'curated' ? (
                <FeedFormField
                  ui={ui}
                  label="Curated IOC public IDs"
                  helper="One UUID per line (or comma-separated). Safety filters still apply; Basic Filters and Advanced Query do not constrain membership."
                  fullWidth
                >
                  <textarea
                    value={form.curated_ioc_public_ids_text}
                    onChange={(e) => setForm((x) => ({ ...x, curated_ioc_public_ids_text: e.target.value }))}
                    style={{ ...ui.textarea, fontFamily: 'monospace' }}
                    rows={8}
                    placeholder={'00000000-0000-4000-8000-000000000001\n00000000-0000-4000-8000-000000000002'}
                    spellCheck={false}
                  />
                </FeedFormField>
              ) : (
                <>
                  <FeedFormField
                    ui={ui}
                    label="IOC Types"
                    helper="Indicators this feed will publish. Select one or more types (ip, domain, url, hash)."
                    fullWidth
                  >
                    <FeedIocTypeMultiSelect
                      ui={ui}
                      value={form.ioc_types}
                      onChange={(next) => setForm((x) => ({ ...x, ioc_types: next }))}
                      errorId={formError && !form.ioc_types?.length ? 'feed-ioc-types-error' : undefined}
                    />
                    {!form.ioc_types?.length ? (
                      <p id="feed-ioc-types-error" style={{ color: '#fca5a5', fontSize: 12, margin: '6px 0 0' }}>
                        Select at least one IOC type
                      </p>
                    ) : null}
                  </FeedFormField>
                  <FeedFormField ui={ui} label="Window" helper="Time range of IOCs included in this published feed.">
                    <select value={form.time_window} onChange={(e) => setForm((x) => ({ ...x, time_window: e.target.value }))} style={ui.select}>
                      {FEED_WINDOW_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                    </select>
                  </FeedFormField>
                  <FeedFormField
                    ui={ui}
                    label="Threat Feeds"
                    helper="Optional. Leave empty to include all feeds, or select integration feeds, custom threat feeds, and manual IOC sources to limit IOC provenance."
                    fullWidth
                  >
                    <FeedIntegrationMultiSelect
                      ui={ui}
                      options={sourceFeeds}
                      value={form.include_feed_keys}
                      onChange={(next) => setForm((x) => ({ ...x, include_feed_keys: next }))}
                    />
                  </FeedFormField>
                </>
              )}
              {canWrite ? (
                <div style={{ gridColumn: '1 / -1', marginTop: 8 }}>
                  <button type="button" style={ui.btn} disabled={previewBusy} onClick={() => previewFeedDefinition().catch(() => {})}>
                    {previewBusy ? 'Previewing…' : 'Preview membership'}
                  </button>
                  {previewResult ? (
                    <div style={{ marginTop: 10, padding: 12, border: '1px solid #334155', borderRadius: 10, background: '#0b1120', color: '#cbd5e1', fontSize: 13 }}>
                      <div>Mode: <b>{previewResult.filter_mode}</b> · Total: <b>{previewResult.total}</b>
                        {previewResult.truncated ? ' (truncated)' : ''}
                      </div>
                      {previewResult.validation_errors?.length ? (
                        <div style={{ color: '#fca5a5', marginTop: 6 }}>{previewResult.validation_errors.join('; ')}</div>
                      ) : null}
                      {previewResult.warnings?.length ? (
                        <div style={{ color: '#fcd34d', marginTop: 6 }}>{previewResult.warnings.join('; ')}</div>
                      ) : null}
                      {Array.isArray(previewResult.items) && previewResult.items.length ? (
                        <ul style={{ margin: '8px 0 0', paddingLeft: 18, maxHeight: 160, overflow: 'auto' }}>
                          {previewResult.items.slice(0, 20).map((it) => (
                            <li key={`${it.public_id || it.value}`}>
                              <code>{it.type}</code> {it.value}
                            </li>
                          ))}
                        </ul>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              ) : null}
            </FeedFormSection>

            <FeedFormSection title="Safety filters">
              <div style={{ gridColumn: '1 / -1', display: 'flex', flexWrap: 'wrap', gap: 16 }}>
                <label style={ui.checkLabel}>
                  <input type="checkbox" checked={form.exclude_false_positive} onChange={(e) => setForm((x) => ({ ...x, exclude_false_positive: e.target.checked }))} />
                  Exclude false positives
                </label>
                <label style={ui.checkLabel}>
                  <input type="checkbox" checked={form.exclude_expired} onChange={(e) => setForm((x) => ({ ...x, exclude_expired: e.target.checked }))} />
                  Exclude expired
                </label>
              </div>
              <FeedFormField ui={ui} label="Include Tags" helper="Optional. Comma-separated tag names.">
                <input value={form.include_tags} onChange={(e) => setForm((x) => ({ ...x, include_tags: e.target.value }))} style={ui.input} />
              </FeedFormField>
              <FeedFormField ui={ui} label="Exclude Tags" helper="Optional. Comma-separated tag names.">
                <input value={form.exclude_tags} onChange={(e) => setForm((x) => ({ ...x, exclude_tags: e.target.value }))} style={ui.input} />
              </FeedFormField>
            </FeedFormSection>

            <FeedFormSection title="Output format">
              <div style={{ gridColumn: '1 / -1' }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }} role="group" aria-label="Output formats">
                  {[{ v: 'txt', label: 'TXT' }, { v: 'json', label: 'JSON' }, { v: 'stix', label: 'STIX 2.1' }].map((opt) => {
                    const checked = normalizeFeedFormats(form.formats).includes(opt.v);
                    return (
                      <label key={opt.v} style={ui.checkLabel}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => setForm((x) => toggleFeedFormat(x, opt.v))}
                        />
                        {opt.label}
                      </label>
                    );
                  })}
                </div>
                {!normalizeFeedFormats(form.formats).length ? (
                  <p style={{ color: '#fca5a5', fontSize: 12, margin: '8px 0 0' }}>
                    Select at least one output format
                  </p>
                ) : (
                  <p style={{ ...ui.helper, marginTop: 8 }}>
                    Enable at least one format. Public pull defaults to TXT when enabled; use ?format=json or ?format=stix. STIX 2.1 Bundles import into MISP and are also served read-only at /taxii2/.
                  </p>
                )}
              </div>
              {feedHasJsonFormat(form) || feedHasStixFormat(form) ? (
                <div style={{ gridColumn: '1 / -1', display: 'flex', flexWrap: 'wrap', gap: 16 }}>
                  {feedHasJsonFormat(form) ? (
                    <label style={ui.checkLabel}>
                      <input
                        type="checkbox"
                        checked={form.include_source_metadata !== false}
                        onChange={(e) => setForm((x) => ({ ...x, include_source_metadata: e.target.checked }))}
                      />
                      Source metadata
                    </label>
                  ) : null}
                  <label style={ui.checkLabel}>
                    <input
                      type="checkbox"
                      checked={form.include_classification !== false}
                      onChange={(e) => setForm((x) => ({ ...x, include_classification: e.target.checked }))}
                    />
                    Tags &amp; classification
                  </label>
                  {feedHasJsonFormat(form) ? (
                    <label style={ui.checkLabel}>
                      <input
                        type="checkbox"
                        checked={form.include_enrichment === true}
                        onChange={(e) => setForm((x) => ({ ...x, include_enrichment: e.target.checked }))}
                      />
                      Enrichment data
                    </label>
                  ) : null}
                </div>
              ) : null}
            </FeedFormSection>

            <FeedFormSection title="Delivery">
              <FeedFormField ui={ui} label="Max Items" helper="Optional cap for products that support limited feed size, e.g. 40,000 IPs.">
                <input type="number" min={1} placeholder="optional" value={form.max_items} onChange={(e) => setForm((x) => ({ ...x, max_items: e.target.value }))} style={ui.input} />
              </FeedFormField>
              <FeedFormField ui={ui} label="Refresh Interval (minutes)" helper="How often this feed is refreshed. Minimum 5 minutes.">
                <input type="number" min={5} value={form.refresh_interval_minutes} onChange={(e) => setForm((x) => ({ ...x, refresh_interval_minutes: e.target.value }))} style={ui.input} />
              </FeedFormField>
            </FeedFormSection>

            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 8, paddingTop: 16, borderTop: '1px solid #334155' }}>
              <button type="button" style={ui.btn} onClick={closeFormModal} data-modal-cancel>Cancel</button>
              <button type="submit" style={ui.btnPrimary} disabled={!canWrite || saving}>
                {saving ? 'Saving…' : (editing ? 'Save changes' : 'Create Feed')}
              </button>
            </div>
          </form>
        </ModalOverlay>
      ) : null}

      {urlTemplateFeed ? (
        <FeedUrlTemplateModal ui={ui} feed={urlTemplateFeed} onClose={() => setUrlTemplateFeed(null)} />
      ) : null}
    </AppShell>
  );
}

// Per-endpoint badge colors, matching the format badges used in the feeds table.
function feedUrlBadgeStyle(key) {
  const variants = {
    txt: { background: 'rgba(59, 130, 246, 0.15)', color: '#93c5fd', border: '1px solid #1e40af' },
    json: { background: 'rgba(168, 85, 247, 0.15)', color: '#d8b4fe', border: '1px solid #6b21a8' },
    stix: { background: 'rgba(16, 185, 129, 0.15)', color: '#6ee7b7', border: '1px solid #047857' },
    taxii: { background: 'rgba(148, 163, 184, 0.15)', color: '#cbd5e1', border: '1px solid #475569' }
  };
  return variants[key] || variants.taxii;
}

// One endpoint row inside the Feed URLs panel: badge + readonly URL field + inline-feedback Copy.
function FeedUrlRow({ ui, row, isLast }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    if (!navigator.clipboard?.writeText) return;
    navigator.clipboard.writeText(row.url).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }).catch(() => {});
  };
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 12px', borderBottom: isLast ? 'none' : '1px solid #1e293b' }}>
      <span
        style={{
          flexShrink: 0,
          minWidth: 56,
          textAlign: 'center',
          padding: '4px 6px',
          borderRadius: 6,
          fontSize: 11,
          fontWeight: 700,
          letterSpacing: '0.04em',
          ...feedUrlBadgeStyle(row.key)
        }}
      >
        {row.label}
      </span>
      <input
        type="text"
        readOnly
        value={row.url}
        title={row.url}
        onFocus={(e) => e.target.select()}
        aria-label={`${row.label} feed URL`}
        style={{
          flex: 1,
          minWidth: 0,
          padding: '7px 10px',
          borderRadius: 6,
          border: '1px solid #334155',
          background: '#020617',
          color: '#cbd5e1',
          fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace",
          fontSize: 12,
          boxSizing: 'border-box'
        }}
      />
      <button
        type="button"
        onClick={copy}
        aria-label={row.copyAria}
        style={{ ...ui.btnCompact, flexShrink: 0, minWidth: 72, whiteSpace: 'nowrap' }}
      >
        {copied ? 'Copied' : 'Copy'}
      </button>
    </div>
  );
}

function FeedUrlTemplateModal({ ui, feed, onClose }) {
  const formats = normalizeFeedFormats(feed.formats || (feed.format ? [feed.format] : ['txt']));
  const rows = formats.map((fmt) => ({
    key: fmt,
    label: fmt.toUpperCase(),
    url: publishedFeedUrlTemplate(feed.slug, formats.length > 1 || fmt !== 'txt' ? fmt : null),
    copyAria: `Copy ${fmt.toUpperCase()} feed URL`
  }));
  // STIX feeds are also served read-only over TAXII 2.1; keep that endpoint discoverable.
  if (formats.includes('stix')) {
    rows.push({
      key: 'taxii',
      label: 'TAXII',
      url: `${window.location.origin}/taxii2/talonhound/collections/${feed.slug || '{slug}'}/objects/`,
      copyAria: 'Copy TAXII 2.1 collection URL'
    });
  }
  return (
    <div
      style={{ position: 'fixed', inset: 0, background: 'rgba(2,6,23,0.72)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1001, padding: 16 }}
      onClick={onClose}
    >
      <div style={{ ...ui.modal, maxWidth: 620, width: '100%' }} onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label={`Feed URLs for ${feed.name}`}>
        <h3 style={{ marginTop: 0, marginBottom: 4, color: '#f1f5f9' }}>Feed URLs — {feed.name}</h3>
        <p style={ui.modalSub}>
          Use a Published Feed API key to access this feed — replace <code style={{ color: '#cbd5e1' }}>&#123;API_KEY&#125;</code> with your key.
        </p>

        <div style={{ border: '1px solid #334155', borderRadius: 8, background: '#0f172a', overflow: 'hidden' }}>
          {rows.map((row, i) => (
            <FeedUrlRow key={row.key} ui={ui} row={row} isLast={i === rows.length - 1} />
          ))}
        </div>

        {formats.includes('stix') ? (
          <p style={{ ...ui.helper, marginTop: 10 }}>
            The <strong style={{ color: '#cbd5e1' }}>TAXII</strong> endpoint is for TAXII 2.1 clients (e.g. MISP): use the collection URL above and send the key as an{' '}
            <code style={{ color: '#cbd5e1' }}>Authorization: Bearer &lt;key&gt;</code> header. Opening it directly in a browser returns 401.
          </p>
        ) : null}

        <p style={{ ...ui.helper, marginTop: 12 }}>
          Create or reveal a Published Feed key under{' '}
          <Link to="/administration/api-keys" style={{ color: '#93c5fd', fontWeight: 600 }}>Administration › API Keys</Link>.
        </p>
        <button type="button" style={{ ...ui.btn, marginTop: 12, width: '100%' }} onClick={onClose}>Done</button>
      </div>
    </div>
  );
}

function AuditLogsPage() {
  const { isAdmin } = useSession();
  const ui = PUBLISHED_FEEDS_UI;
  const [items, setItems] = useState([]);
  const [hasMore, setHasMore] = useState(false);
  const [nextCursor, setNextCursor] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  // Committed query — every field is enforced server-side. Default: Last 24h.
  const [committed, setCommitted] = useState(() => {
    const r = resolvePresetRange(AUDIT_DEFAULT_RANGE) || {};
    return {
      rangeKey: AUDIT_DEFAULT_RANGE,
      from: r.from || null,
      to: r.to || null,
      search: '',
      action: '',
      entityType: '',
      severity: '',
      status: '',
      limit: AUDIT_DEFAULT_PAGE_SIZE
    };
  });
  // Staged text/custom inputs applied via Apply / Enter (avoids per-keystroke queries).
  const [rangeKey, setRangeKey] = useState(AUDIT_DEFAULT_RANGE);
  const [searchInput, setSearchInput] = useState('');
  const [actionInput, setActionInput] = useState('');
  const [entityInput, setEntityInput] = useState('');
  const [customFromInput, setCustomFromInput] = useState('');
  const [customToInput, setCustomToInput] = useState('');
  const [filterError, setFilterError] = useState('');
  // Forward-cursor stack; the exact previous cursor is kept for Previous.
  const [nav, setNav] = useState(() => initialCursorStack());
  const [detailItem, setDetailItem] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // Merge a committed-filter change and reset pagination to the first page.
  const commit = useCallback((partial) => {
    setCommitted((prev) => ({ ...prev, ...partial }));
    setNav(initialCursorStack());
  }, []);

  const rangeLabel = committed.rangeKey === 'custom' ? 'Custom' : auditRangeLabel(committed.rangeKey);

  const load = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setError('');
    try {
      const params = { limit: committed.limit };
      if (committed.from) params.from = committed.from;
      if (committed.to) params.to = committed.to;
      if (committed.search) params.search = committed.search;
      if (committed.action) params.action = committed.action;
      if (committed.entityType) params.entity_type = committed.entityType;
      if (committed.severity) params.severity = committed.severity;
      if (committed.status) params.status = committed.status;
      const cursor = currentCursor(nav);
      if (cursor) params.cursor = cursor;
      const { data } = await api.get('/audit-logs', { params });
      setItems(Array.isArray(data?.items) ? data.items : []);
      setHasMore(Boolean(data?.has_more));
      setNextCursor(data?.next_cursor || null);
    } catch (err) {
      setItems([]);
      setHasMore(false);
      setNextCursor(null);
      setError(apiErrorMessage(err, 'Failed to load audit logs'));
    } finally {
      setLoading(false);
    }
  }, [isAdmin, committed, nav]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  async function openDetail(row) {
    if (!row?.id) return;
    setDetailLoading(true);
    setDetailItem(row);
    try {
      const { data } = await api.get(`/audit-logs/${row.id}`);
      if (data?.item) setDetailItem(data.item);
    } catch {
      /* keep list row data */
    } finally {
      setDetailLoading(false);
    }
  }

  // Time-range preset selector — presets commit immediately; Custom waits for Apply.
  function onRangeChange(value) {
    setRangeKey(value);
    setFilterError('');
    if (value !== 'custom') {
      const r = resolvePresetRange(value);
      if (r) commit({ rangeKey: value, from: r.from, to: r.to });
    }
  }

  function applyFilters() {
    const partial = {
      search: searchInput.trim(),
      action: actionInput.trim(),
      entityType: entityInput.trim()
    };
    if (rangeKey === 'custom') {
      const fromIso = systemLocalInputToUtcIso(customFromInput);
      const toIso = systemLocalInputToUtcIso(customToInput);
      const check = validateCustomRange(fromIso, toIso);
      if (!check.ok) {
        setFilterError(check.error);
        return;
      }
      partial.rangeKey = 'custom';
      partial.from = check.from;
      partial.to = check.to;
    }
    setFilterError('');
    commit(partial);
  }

  async function exportCsv() {
    try {
      const params = {};
      if (committed.from) params.from = committed.from;
      if (committed.to) params.to = committed.to;
      if (committed.search) params.search = committed.search;
      if (committed.action) params.action = committed.action;
      if (committed.entityType) params.entity_type = committed.entityType;
      if (committed.severity) params.severity = committed.severity;
      if (committed.status) params.status = committed.status;
      const res = await api.get('/audit-logs/export.csv', { params, responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([res.data], { type: 'text/csv' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = 'audit-logs.csv';
      a.click();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setError(apiErrorMessage(err, 'Export failed'));
    }
  }

  if (!isAdmin) {
    return (
      <AppShell>
        <section style={ui.section}>
          <h1 style={ui.pageTitle}>Audit Logs</h1>
          <p style={ui.pageSub}>Admin access required.</p>
        </section>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <section style={ui.section}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h1 style={ui.pageTitle}>Audit Logs</h1>
          </div>
          <button type="button" style={ui.btn} onClick={exportCsv}>Export CSV</button>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 10, marginTop: 16 }}>
          <select style={ui.select} value={rangeKey} onChange={(e) => onRangeChange(e.target.value)} title="Time range">
            {AUDIT_RANGE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>{opt.label}</option>
            ))}
          </select>
          <input style={ui.input} placeholder="Search…" value={searchInput} onChange={(e) => setSearchInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && applyFilters()} />
          <input style={ui.input} placeholder="Action (e.g. ioc.created)" value={actionInput} onChange={(e) => setActionInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && applyFilters()} />
          <input style={ui.input} placeholder="Resource / entity type" value={entityInput} onChange={(e) => setEntityInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && applyFilters()} />
          <select style={ui.select} value={committed.severity} onChange={(e) => commit({ severity: e.target.value })}>
            <option value="">All severities</option>
            <option value="info">Info</option>
            <option value="warning">Warning</option>
            <option value="critical">Critical</option>
          </select>
          <select style={ui.select} value={committed.status} onChange={(e) => commit({ status: e.target.value })}>
            <option value="">All statuses</option>
            <option value="success">Success</option>
            <option value="partial">Partial</option>
            <option value="failed">Failed</option>
          </select>
          {rangeKey === 'custom' ? (
            <>
              <input style={ui.input} type="datetime-local" value={customFromInput} onChange={(e) => setCustomFromInput(e.target.value)} title="From" />
              <input style={ui.input} type="datetime-local" value={customToInput} onChange={(e) => setCustomToInput(e.target.value)} title="To" />
            </>
          ) : null}
          <select style={ui.select} value={committed.limit} onChange={(e) => commit({ limit: Number(e.target.value) })}>
            {AUDIT_PAGE_SIZE_OPTIONS.map((n) => (
              <option key={n} value={n}>{n} / page</option>
            ))}
          </select>
          <button type="button" style={ui.btn} onClick={applyFilters}>Apply</button>
        </div>

        {filterError ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{filterError}</div> : null}
        {error ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{error}</div> : null}

        <div style={{ marginTop: 16, overflowX: 'auto' }}>
          <table className="ioc-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th style={ui.th}>Date</th>
                <th style={ui.th}>Actor</th>
                <th style={ui.th}>Action</th>
                <th style={ui.th}>Entity</th>
                <th style={ui.th}>Severity</th>
                <th style={ui.th}>Status</th>
                <th style={ui.th}>IP</th>
                <th style={ui.th}>Source</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={8} style={ui.td}>Loading…</td></tr>
              ) : !items.length ? (
                <tr><td colSpan={8} style={ui.td}>{AUDIT_EMPTY_STATE}</td></tr>
              ) : items.map((row) => (
                <tr key={row.id} style={{ cursor: 'pointer' }} onClick={() => openDetail(row)}>
                  <td style={ui.td}>{formatAuditDate(row.created_at)}</td>
                  <td style={ui.td}>{auditActorLabel(row)}</td>
                  <td style={ui.td}>
                    <div style={{ fontWeight: 600 }}>{row.action_label || row.action}</div>
                    <div style={{ fontSize: 11, color: '#64748b' }}>{row.action}</div>
                  </td>
                  <td style={ui.td}>
                    <AuditEntityCell row={row} />
                  </td>
                  <td style={ui.td}><span style={auditSeverityBadgeStyle(row.severity)}>{row.severity}</span></td>
                  <td style={ui.td}><span style={auditStatusBadgeStyle(row.status)}>{row.status}</span></td>
                  <td style={ui.td}>{row.ip_address || '—'}</td>
                  <td style={ui.td}>{row.source || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 14, gap: 10, flexWrap: 'wrap' }}>
          <span style={{ color: '#94a3b8', fontSize: 13 }}>
            {auditFooterText({ pageIndex: nav.pageIndex, limit: committed.limit, count: items.length, rangeLabel })}
          </span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" style={ui.btn} disabled={loading || !canGoPrevious(nav)} onClick={() => setNav((s) => goPrevious(s))}>Previous</button>
            <button type="button" style={ui.btn} disabled={loading || !hasMore} onClick={() => setNav((s) => goNext(s, nextCursor))}>Next</button>
          </div>
        </div>
      </section>

      {detailItem ? (
        <ModalOverlay onClose={() => setDetailItem(null)}>
          <h3 style={{ margin: '0 0 12px', color: '#f8fafc' }}>Audit Log #{detailItem.id}</h3>
          {detailLoading ? <p style={ui.helper}>Loading details…</p> : null}
          <div style={{ display: 'grid', gap: 10, maxHeight: '70vh', overflowY: 'auto' }}>
            <div><strong>Date:</strong> {formatAuditDate(detailItem.created_at)}</div>
            <div><strong>Actor:</strong> {auditActorLabel(detailItem)} ({detailItem.actor_role || '—'})</div>
            <div><strong>Action:</strong> {detailItem.action_label || detailItem.action} <span style={{ color: '#64748b' }}>({detailItem.action})</span></div>
            <div><strong>Entity:</strong> {detailItem.entity_type} · <span title={formatAuditEntityPrimary(detailItem)}>{truncateAuditText(formatAuditEntityPrimary(detailItem), 120)}</span></div>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>{formatAuditEntitySubtitle(detailItem)}</div>
            <AuditThreatLibrarySummary item={detailItem} />
            <AuditExpirationSummary item={detailItem} />
            <AuditTaxonomySummary item={detailItem} />
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <span style={auditSeverityBadgeStyle(detailItem.severity)}>{detailItem.severity}</span>
              <span style={auditStatusBadgeStyle(detailItem.status)}>{detailItem.status}</span>
            </div>
            <div><strong>Request:</strong> IP {detailItem.ip_address || '—'} · {detailItem.user_agent || '—'} · req {detailItem.request_id || '—'} · source {detailItem.source || '—'}</div>
            <div>
              <strong>before_data</strong>
              <pre style={{ ...ui.code, marginTop: 6, whiteSpace: 'pre-wrap', maxHeight: 180, overflow: 'auto' }}>{auditJsonBlock(detailItem.before_data)}</pre>
            </div>
            <div>
              <strong>after_data</strong>
              <pre style={{ ...ui.code, marginTop: 6, whiteSpace: 'pre-wrap', maxHeight: 180, overflow: 'auto' }}>{auditJsonBlock(detailItem.after_data)}</pre>
            </div>
            <div>
              <strong>metadata</strong>
              <pre style={{ ...ui.code, marginTop: 6, whiteSpace: 'pre-wrap', maxHeight: 180, overflow: 'auto' }}>{auditJsonBlock(detailItem.metadata)}</pre>
            </div>
          </div>
          <div style={{ marginTop: 14, textAlign: 'right' }}>
            <button type="button" style={ui.btn} onClick={() => setDetailItem(null)}>Close</button>
          </div>
        </ModalOverlay>
      ) : null}
    </AppShell>
  );
}

function apiKeyStatusStyle(status) {
  const map = {
    active: { bg: 'rgba(34,197,94,0.15)', c: '#86efac', b: '#166534' },
    expired: { bg: 'rgba(234,179,8,0.15)', c: '#fcd34d', b: '#854d0e' },
    disabled: { bg: 'rgba(148,163,184,0.15)', c: '#94a3b8', b: '#475569' }
  };
  const s = map[status] || map.disabled;
  return {
    display: 'inline-block', padding: '2px 8px', borderRadius: 999, fontSize: 10,
    fontWeight: 700, textTransform: 'uppercase', background: s.bg, color: s.c,
    border: `1px solid ${s.b}`
  };
}

const DELETE_KEY_WARNING = 'This API key will permanently stop working and cannot be restored.';

function ApiKeysPage() {
  const { isAdmin } = useSession();
  const feedback = useAppFeedback();
  const ui = PUBLISHED_FEEDS_UI;
  const [loading, setLoading] = useState(true);
  const [keys, setKeys] = useState([]);
  const [ownerUsers, setOwnerUsers] = useState([]);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [form, setForm] = useState({ name: '', access_profile: 'published_feed', enabled: true, owner_public_id: '' });
  const [formError, setFormError] = useState('');
  // Revealed plaintext values live only in component memory — never persisted.
  const [revealed, setRevealed] = useState({});
  const [revealing, setRevealing] = useState({});
  const [createdKey, setCreatedKey] = useState(null);
  // Delete requires explicit confirmation in a modal before any request is sent.
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const [toast, setToast] = useState('');
  const [saving, setSaving] = useState(false);

  const mcpProfileSelected = accessProfileRequiresOwner(form.access_profile);
  const ownerSelectOptions = buildOwnerSelectOptions(ownerUsers);

  useEffect(() => {
    if (!toast) return undefined;
    const t = setTimeout(() => setToast(''), 3500);
    return () => clearTimeout(t);
  }, [toast]);

  useEffect(() => {
    if (!showCreateModal) return undefined;
    function onKey(e) {
      if (e.key === 'Escape') setShowCreateModal(false);
    }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [showCreateModal]);

  async function loadAll() {
    setLoading(true);
    try {
      const { data } = await api.get('/api-keys');
      setKeys(data?.api_keys || []);
    } catch {
      setKeys([]);
    } finally {
      setLoading(false);
    }
  }

  async function loadOwnerUsers() {
    if (!isAdmin) return;
    try {
      const { data } = await api.get('/users');
      setOwnerUsers(Array.isArray(data?.users) ? data.users : []);
    } catch {
      setOwnerUsers([]);
    }
  }

  useEffect(() => { loadAll().catch(() => {}); }, []);
  useEffect(() => { loadOwnerUsers().catch(() => {}); }, [isAdmin]);

  function openCreateModal() {
    setForm({ name: '', access_profile: 'published_feed', enabled: true, owner_public_id: '' });
    setFormError('');
    setShowCreateModal(true);
    loadOwnerUsers().catch(() => {});
  }

  function copyText(text) {
    navigator.clipboard?.writeText(text).then(() => feedback.success('Copied')).catch(() => feedback.info(text));
  }

  function hideKey(keyId) {
    setRevealed((p) => {
      const next = { ...p };
      delete next[keyId];
      return next;
    });
  }

  async function fetchReveal(keyId) {
    const { data } = await api.get(`/api-keys/${keyId}/reveal`);
    return data?.token;
  }

  async function toggleReveal(key) {
    if (!isAdmin || !key.revealable) return;
    if (revealed[key.id]) { hideKey(key.id); return; }
    setRevealing((p) => ({ ...p, [key.id]: true }));
    try {
      const token = await fetchReveal(key.id);
      if (token) setRevealed((p) => ({ ...p, [key.id]: token }));
    } catch (err) {
      feedback.error(err.response?.data?.message || 'Failed to reveal API key');
    } finally {
      setRevealing((p) => ({ ...p, [key.id]: false }));
    }
  }

  async function copyKey(key) {
    if (!isAdmin || !key.revealable) return;
    try {
      // Always fetch through the reveal endpoint so every copy is audited.
      const token = await fetchReveal(key.id);
      if (token) copyText(token);
    } catch (err) {
      feedback.error(err.response?.data?.message || 'Failed to copy API key');
    }
  }

  async function createKey(e) {
    e.preventDefault();
    if (!isAdmin || saving) return;
    setSaving(true);
    setFormError('');
    const parsed = apiKeyCreatePayload({
      name: form.name,
      accessProfile: form.access_profile,
      enabled: form.enabled,
      ownerPublicId: form.owner_public_id || undefined
    });
    if (!parsed.ok) {
      if (parsed.errors.includes('name')) setFormError('Enter a key name.');
      else if (parsed.errors.includes('owner')) setFormError('Select an owner user for MCP credentials.');
      else setFormError('Select an access profile.');
      setSaving(false);
      return;
    }
    try {
      const { data } = await api.post('/api-keys', parsed.body);
      const label = accessProfileLabel(parsed.body.access_profile);
      setShowCreateModal(false);
      setCreatedKey({
        title: `${label} API key created`,
        token: data.token,
        access_profile: parsed.body.access_profile
      });
      await loadAll();
    } catch (err) {
      setFormError(err.response?.data?.message || 'Failed to create API key');
    } finally {
      setSaving(false);
    }
  }

  async function toggleEnabled(key) {
    if (!isAdmin || key.status === 'expired') return;
    try {
      await api.patch(`/api-keys/${key.id}`, { enabled: !key.enabled });
      setToast(key.enabled ? 'API key disabled' : 'API key enabled');
      await loadAll();
    } catch (err) {
      feedback.error(err.response?.data?.message || 'Failed to update API key');
    }
  }

  async function confirmDelete() {
    if (!isAdmin || !deleteTarget) return;
    setDeleting(true);
    try {
      await api.delete(`/api-keys/${deleteTarget.id}`);
      hideKey(deleteTarget.id);
      setDeleteTarget(null);
      setToast('API key deleted');
      await loadAll();
    } catch (err) {
      feedback.error(err.response?.data?.message || 'Failed to delete API key');
    } finally {
      setDeleting(false);
    }
  }

  return (
    <AppShell>
      <section className="published-feeds-page api-keys-page" style={ui.section}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, marginBottom: 8, flexWrap: 'wrap' }}>
          <div>
            <h2 style={ui.pageTitle}>API Keys</h2>
            <p style={ui.pageSub}>{API_KEYS_PAGE_DESCRIPTION}</p>
            <p style={{ ...ui.pageSub, marginTop: 6 }}>{MCP_HELP_TEXT} Endpoint: <code style={{ color: '#cbd5e1' }}>{MCP_ENDPOINT_PATH}</code></p>
          </div>
          <div style={{ display: 'flex', gap: 8, flexShrink: 0, flexWrap: 'wrap' }}>
            <a href={API_DOCS_PATH} target="_blank" rel="noreferrer" style={{ ...ui.btn, textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}>
              API Documentation
            </a>
            <button type="button" style={ui.btn} onClick={() => loadAll().catch(() => {})}>Refresh</button>
            {isAdmin ? (
              <button type="button" style={ui.btnPrimary} onClick={openCreateModal}>Create API Key</button>
            ) : null}
          </div>
        </div>

        {toast ? <div style={{ marginBottom: 10, color: '#86efac' }}>{toast}</div> : null}

        <div style={{ overflowX: 'auto' }}>
          <table className="ioc-table published-feeds-table" width="100%" cellPadding="8" style={{ borderCollapse: 'collapse', fontSize: 13, background: 'transparent' }}>
            <thead>
              <tr style={ui.thead}>
                <th style={ui.th}>Name</th>
                <th style={ui.th}>Type</th>
                <th style={ui.th}>Owner</th>
                <th style={ui.th}>Key</th>
                <th style={ui.th}>Status</th>
                <th style={ui.th}>Last Used</th>
                <th style={ui.th}>Created At</th>
                <th style={ui.th}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr style={ui.tr}><td colSpan={8} style={ui.td}>Loading...</td></tr>
              ) : keys.length ? keys.map((k) => {
                const perm = k.permission_summary || accessProfilePermissionSummary(k.key_type || k.access_profile);
                const typeLabel = k.key_type_label || accessProfileLabel(k.key_type, 'Published Feed');
                const isMcpKey = isMcpAccessProfile(k.key_type);
                const typeColors = k.key_type === 'ioc_management'
                  ? { background: 'rgba(16,185,129,0.15)', color: '#6ee7b7', border: '1px solid #065f46' }
                  : k.key_type === 'ioc_read'
                    ? { background: 'rgba(245,158,11,0.15)', color: '#fcd34d', border: '1px solid #92400e' }
                    : isMcpKey
                      ? { background: 'rgba(14,165,233,0.15)', color: '#7dd3fc', border: '1px solid #0369a1' }
                      : { background: 'rgba(59,130,246,0.15)', color: '#93c5fd', border: '1px solid #1e40af' };
                return (
                  <tr key={k.id} style={ui.tr}>
                    <td style={ui.td}>{k.name}</td>
                    <td style={ui.td}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                        <span style={{
                          ...apiKeyStatusStyle('active'),
                          ...typeColors,
                          width: 'fit-content'
                        }}>
                          {typeLabel}
                        </span>
                        {perm ? <span style={{ fontSize: 11, color: '#94a3b8' }}>{perm}</span> : null}
                      </div>
                    </td>
                    <td style={ui.td}>
                      {k.owner_username
                        ? (
                          <span style={{ fontSize: 12, color: '#cbd5e1' }}>
                            {k.owner_username}
                            {k.owner_role ? <span style={{ color: '#94a3b8' }}> ({k.owner_role})</span> : null}
                          </span>
                          )
                        : <span style={{ color: '#64748b' }}>—</span>}
                    </td>
                    <td style={ui.td}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <code style={{ fontSize: 12, color: '#cbd5e1', wordBreak: 'break-all' }}>
                          {revealed[k.id] || k.masked_key}
                        </code>
                        {isAdmin && k.revealable ? (
                          <>
                            <button type="button" style={ui.btnCompact} disabled={revealing[k.id]} onClick={() => toggleReveal(k)}>
                              {revealing[k.id] ? '…' : (revealed[k.id] ? 'Hide' : 'Show')}
                            </button>
                            <button type="button" style={ui.btnCompact} onClick={() => copyKey(k)}>Copy</button>
                          </>
                        ) : (
                          <span style={{ fontSize: 11, color: '#64748b' }} title={isModern ? 'Encryption key unavailable' : 'This legacy key cannot be revealed.'}>
                            {isModern ? 'Not revealable' : 'Legacy — not revealable'}
                          </span>
                        )}
                      </div>
                    </td>
                    <td style={ui.td}><span style={apiKeyStatusStyle(k.status)}>{k.status}</span></td>
                    <td style={ui.td}>{formatUserDateTime(k.last_used_at)}</td>
                    <td style={ui.td}>{formatUserDateTime(k.created_at)}</td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>
                      {isAdmin ? (
                        <>
                          {k.status !== 'expired' ? (
                            <button type="button" style={ui.btnCompact} onClick={() => toggleEnabled(k)}>
                              {k.enabled ? 'Disable' : 'Enable'}
                            </button>
                          ) : null}
                          <button
                            type="button"
                            style={{ ...ui.btnCompact, marginLeft: k.status !== 'expired' ? 6 : 0 }}
                            onClick={() => setDeleteTarget(k)}
                          >
                            Delete
                          </button>
                        </>
                      ) : <span style={ui.muted}>—</span>}
                    </td>
                  </tr>
                );
              }) : (
                <tr>
                  <td colSpan={8} style={{ ...ui.td, padding: 0 }}>
                    <EmptyState
                      title="No API keys yet"
                      description="Create an API key to grant programmatic access with a fixed access profile."
                      ctaLabel="Create API Key"
                      canWrite={isAdmin}
                      onCta={openCreateModal}
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {showCreateModal ? (
        <div
          style={{ position: 'fixed', inset: 0, background: 'rgba(2,6,23,0.72)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000, padding: 16 }}
          onClick={() => setShowCreateModal(false)}
        >
          <div style={ui.formModal} onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-labelledby="create-api-key-title">
            <h3 id="create-api-key-title" style={{ ...ui.formTitle, fontSize: 18, marginBottom: 6 }}>Create API Key</h3>
            <p style={ui.modalSub}>
              Choose a fixed access profile. Scopes are assigned automatically — there is no custom scope editor.
            </p>
            <form onSubmit={createKey}>
              {formError ? <p style={{ color: '#fca5a5', marginTop: 0 }}>{formError}</p> : null}
              <FeedFormField ui={ui} label="Name" fullWidth>
                <input
                  required
                  autoFocus
                  value={form.name}
                  onChange={(e) => setForm((x) => ({ ...x, name: e.target.value }))}
                  style={ui.input}
                  placeholder="e.g. Fortigate-01"
                />
              </FeedFormField>
              <FeedFormField ui={ui} label="Access profile" fullWidth>
                <div style={{ display: 'grid', gap: 10 }}>
                  {ACCESS_PROFILE_OPTIONS.map((opt) => (
                    <label
                      key={opt.id}
                      style={{
                        ...ui.checkLabel,
                        alignItems: 'flex-start',
                        gap: 10,
                        padding: '10px 12px',
                        borderRadius: 10,
                        border: form.access_profile === opt.id ? '1px solid #3b82f6' : '1px solid #334155',
                        background: form.access_profile === opt.id ? 'rgba(59,130,246,0.08)' : '#020617',
                        cursor: 'pointer'
                      }}
                    >
                      <input
                        type="radio"
                        name="access_profile"
                        value={opt.id}
                        checked={form.access_profile === opt.id}
                        onChange={() => setForm((x) => ({
                          ...x,
                          access_profile: opt.id,
                          owner_public_id: nextOwnerPublicIdForProfileChange(
                            x.owner_public_id,
                            opt.id,
                            ownerSelectOptions
                          )
                        }))}
                        style={{ marginTop: 3 }}
                      />
                      <span>
                        <strong style={{ color: '#e2e8f0', display: 'block' }}>{opt.label}</strong>
                        <span style={{ color: '#94a3b8', fontSize: 12, display: 'block', marginTop: 2 }}>{opt.description}</span>
                      </span>
                    </label>
                  ))}
                </div>
              </FeedFormField>
              {mcpProfileSelected ? (
                <FeedFormField ui={ui} label="Owner user" fullWidth>
                  <select
                    required
                    value={form.owner_public_id}
                    onChange={(e) => setForm((x) => ({ ...x, owner_public_id: e.target.value }))}
                    style={ui.input}
                  >
                    <option value="">Select owner…</option>
                    {ownerSelectOptions.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                  <span style={{ ...ui.helper, display: 'block', marginTop: 6 }}>
                    MCP effective permission is the intersection of this key’s scopes and the owner user’s TalonHound role.
                  </span>
                </FeedFormField>
              ) : null}
              <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 16, paddingTop: 16, borderTop: '1px solid #334155' }}>
                <button type="button" style={ui.btn} onClick={() => setShowCreateModal(false)}>Cancel</button>
                <button type="submit" style={ui.btnPrimary} disabled={!isAdmin || saving}>{saving ? 'Creating…' : 'Create API Key'}</button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {createdKey ? (
        <div style={{ position: 'fixed', inset: 0, background: 'rgba(2,6,23,0.72)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1001, padding: 16 }}>
          <div style={{ ...ui.modal, maxWidth: 560, width: '100%' }}>
            <h3 style={{ marginTop: 0, color: '#f1f5f9' }}>{createdKey.title}</h3>
            <p style={ui.modalSub}>
              You can reveal this key again later from the list. Store it securely.
            </p>
            <code style={ui.code}>{createdKey.token}</code>
            <button type="button" style={{ ...ui.btnPrimary, marginTop: 10 }} onClick={() => copyText(createdKey.token)}>Copy key</button>
            <p style={{ ...ui.helper, marginTop: 12 }}>
              {isMcpAccessProfile(createdKey.access_profile) ? (
                <>
                  Connect MCP clients to <code style={{ color: '#cbd5e1' }}>{MCP_ENDPOINT_PATH}</code> with{' '}
                  <code style={{ color: '#cbd5e1' }}>Authorization: Bearer YOUR_KEY</code>. See docs/MCP.md.
                </>
              ) : createdKey.access_profile === 'ioc_management' || createdKey.access_profile === 'ioc_read' ? (
                <>
                  Authenticate management calls with <code style={{ color: '#cbd5e1' }}>Authorization: Bearer YOUR_KEY</code>.
                  See <a href={API_DOCS_PATH} target="_blank" rel="noreferrer" style={{ color: '#93c5fd' }}>API Documentation</a>.
                </>
              ) : (
                <>
                  Use it in a feed pull URL: <code style={{ color: '#cbd5e1' }}>/api/published-feeds/&#123;slug&#125;?api_key=YOUR_KEY</code>.
                </>
              )}
            </p>
            <button type="button" style={{ ...ui.btn, marginTop: 16, width: '100%' }} onClick={() => setCreatedKey(null)}>Done</button>
          </div>
        </div>
      ) : null}

      {deleteTarget ? (
        <div
          style={{ position: 'fixed', inset: 0, background: 'rgba(2,6,23,0.72)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1002, padding: 16 }}
          onClick={() => { if (!deleting) setDeleteTarget(null); }}
        >
          <div style={{ ...ui.modal, maxWidth: 480, width: '100%' }} onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
            <h3 style={{ marginTop: 0, color: '#f1f5f9' }}>Delete API key</h3>
            <p style={{ ...ui.modalSub, color: '#cbd5e1' }}>
              Delete <strong style={{ color: '#f1f5f9' }}>{deleteTarget.name}</strong>?
            </p>
            <p style={{ color: '#fca5a5', fontWeight: 600, margin: '12px 0 0' }}>
              {DELETE_KEY_WARNING}
            </p>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 20 }}>
              <button type="button" className={buttonClassName({ variant: 'secondary' })} disabled={deleting} onClick={() => setDeleteTarget(null)}>Cancel</button>
              <button
                type="button"
                className={buttonClassName({ variant: 'dangerSolid' })}
                disabled={deleting}
                onClick={() => confirmDelete().catch(() => {})}
              >
                {deleting ? 'Deleting…' : 'Delete key'}
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </AppShell>
  );
}

const IOC_EXPIRE_POLICY_OPTIONS = [
  { value: 'never', label: 'Never expire' },
  { value: 'expire_after_days', label: 'Expire after days' },
  { value: 'custom_date', label: 'Custom date' }
];

const DEFAULT_THREAT_CLASSIFICATION_OPTIONS = [{ value: 'unknown', label: 'Unknown' }];

function useThreatClassifications() {
  const [options, setOptions] = useState(DEFAULT_THREAT_CLASSIFICATION_OPTIONS);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const { data } = await api.get('/threat-classifications');
        const list = Array.isArray(data) ? data : (Array.isArray(data?.classifications) ? data.classifications : []);
        if (active && list.length) setOptions(list);
      } catch {
        /* keep default */
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => { active = false; };
  }, []);

  const labelFor = useCallback((value) => {
    const slug = String(value || 'unknown').trim() || 'unknown';
    return options.find((o) => o.value === slug)?.label || formatThreatClassificationLabel(slug);
  }, [options]);

  return { options, loading, labelFor };
}

function normalizeSelectedThreatClasses(selected) {
  const slugs = (Array.isArray(selected) ? selected : [])
    .map((s) => String(s || '').trim())
    .filter((s) => s && s !== 'unknown');
  return [...new Set(slugs)];
}

function formatThreatClassificationsText(classifications, { emptyLabel = 'Unknown' } = {}) {
  const list = Array.isArray(classifications) ? classifications : [];
  const visible = list.filter((x) => x?.value && x.value !== 'unknown');
  if (!visible.length) return emptyLabel;
  return visible.map((x) => x.label || formatThreatClassificationLabel(x.value)).join(', ');
}

function ThreatClassificationBadges({ classifications, max = 5, emptyLabel = 'Unknown' }) {
  const list = Array.isArray(classifications) ? classifications : [];
  const visible = list.filter((x) => x?.value && x.value !== 'unknown');
  const items = visible.length ? visible : [{ label: emptyLabel, value: 'unknown' }];
  const shown = items.slice(0, max);
  return (
    <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
      {shown.map((c) => {
        const origins = Array.isArray(c.origins)
          ? c.origins
          : (c.origin ? [c.origin] : []);
        const fromFeed = origins.includes('feed') || c.origin === 'feed';
        const label = formatThreatClassificationBadgeLabel(c, formatThreatClassificationLabel);
        return (
          <span
            key={c.value}
            title={fromFeed && c.source_name ? `From feed: ${c.source_name}` : undefined}
            style={{
              fontSize: 12,
              padding: '2px 8px',
              borderRadius: 999,
              background: '#1e293b',
              border: '1px solid #334155',
              color: '#e2e8f0'
            }}
          >
            {label}
            {c.active === false ? ' (Inactive)' : ''}
          </span>
        );
      })}
      {items.length > max ? <span style={{ color: '#94a3b8', fontSize: 12 }}>+{items.length - max}</span> : null}
    </span>
  );
}

/**
 * Collapsed, searchable multi-select popover.
 *
 * Closed: a compact field summarizing the selection as chips + "+N more"
 * (or a placeholder / "none" label when empty). Open: a bounded, internally
 * scrolling listbox with a search filter. Escape / outside-click close it;
 * it stays open while toggling multiple values. Selection state is owned by
 * the caller — this component is presentation + interaction only.
 */
function SearchableMultiSelect({
  selectedValues,
  options,
  onToggle,
  onClear,
  disabled = false,
  placeholder = 'Select…',
  searchPlaceholder = 'Search…',
  noneOption = null,
  chipLabelFor,
  renderOptionMeta,
  ariaLabel,
  emptyOptionsLabel = 'No options available',
  noMatchLabel = 'No matches',
  inline = false,
  searchInputRef = null,
  // Server-side search: options are already filtered for `query` by the caller.
  onQueryChange = null,
  serverFiltered = false,
  loading = false,
  listFooter = null
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');

  useEffect(() => {
    if (typeof onQueryChange === 'function') onQueryChange(query);
  }, [query, onQueryChange]);
  const containerRef = useRef(null);
  const searchRef = useRef(null);
  const triggerRef = useRef(null);
  const listboxIdRef = useRef(`msel-${Math.random().toString(36).slice(2, 9)}`);

  const selected = Array.isArray(selectedValues) ? selectedValues.map(String) : [];
  const optionList = Array.isArray(options) ? options : [];

  const labelFor = useCallback((value) => {
    if (typeof chipLabelFor === 'function') {
      const custom = chipLabelFor(value);
      if (custom) return custom;
    }
    const opt = optionList.find((o) => String(o.value) === String(value));
    return opt?.label || String(value);
  }, [chipLabelFor, optionList]);

  const filtered = useMemo(
    () => (serverFiltered ? optionList : filterMultiSelectOptions(optionList, query, (o) => o.label)),
    [optionList, query, serverFiltered]
  );
  const { chips, overflowCount } = summarizeMultiSelectChips(selected, labelFor, MULTI_SELECT_MAX_CHIPS);
  const showNoneRow = Boolean(noneOption) && !String(query || '').trim();

  useEffect(() => {
    if (!open) return undefined;
    const onDocMouseDown = (evt) => {
      if (!containerRef.current) return;
      if (!containerRef.current.contains(evt.target)) setOpen(false);
    };
    document.addEventListener('mousedown', onDocMouseDown);
    return () => document.removeEventListener('mousedown', onDocMouseDown);
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const t = setTimeout(() => { try { searchRef.current?.focus(); } catch { /* ignore */ } }, 0);
    return () => clearTimeout(t);
  }, [open]);

  function closeMenu({ restoreFocus = false } = {}) {
    setOpen(false);
    setQuery('');
    if (restoreFocus) {
      try { triggerRef.current?.focus(); } catch { /* ignore */ }
    }
  }

  function onTriggerKeyDown(e) {
    if (disabled) return;
    if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      setOpen(true);
    } else if (e.key === 'Escape' && open) {
      e.preventDefault();
      closeMenu({ restoreFocus: true });
    }
  }

  function onMenuKeyDown(e) {
    if (e.key === 'Escape') {
      // Close only the popover; don't let an enclosing modal also close.
      e.stopPropagation();
      e.preventDefault();
      closeMenu({ restoreFocus: true });
    }
  }

  const fieldStyle = {
    display: 'flex',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 6,
    width: '100%',
    minHeight: 42,
    padding: '7px 10px',
    borderRadius: 10,
    border: `1px solid ${open ? '#2563eb' : '#334155'}`,
    background: '#020617',
    color: '#e2e8f0',
    boxSizing: 'border-box',
    cursor: disabled ? 'not-allowed' : 'pointer',
    opacity: disabled ? 0.6 : 1
  };
  const chipStyle = {
    display: 'inline-flex',
    alignItems: 'center',
    gap: 4,
    fontSize: 12,
    padding: '2px 8px',
    borderRadius: 999,
    background: '#172554',
    border: '1px solid #334155',
    color: '#bfdbfe'
  };
  const optionRowStyle = {
    display: 'flex',
    alignItems: 'center',
    gap: 8,
    fontSize: 13,
    padding: '6px 4px',
    borderRadius: 6,
    cursor: disabled ? 'not-allowed' : 'pointer'
  };

  const chipsContent = chips.length ? (
    <>
      {chips.map((chip) => (
        <span key={chip.value} style={chipStyle}>
          {chip.label}
          {!disabled ? (
            <button
              type="button"
              onClick={(e) => { e.stopPropagation(); onToggle(chip.value); }}
              aria-label={`Remove ${chip.label}`}
              style={{ border: 'none', background: 'transparent', color: '#94a3b8', cursor: 'pointer', padding: 0, lineHeight: 1, fontSize: 14 }}
            >
              ×
            </button>
          ) : null}
        </span>
      ))}
      {overflowCount > 0 ? (
        <span style={{ color: '#94a3b8', fontSize: 12 }}>+{overflowCount} more</span>
      ) : null}
    </>
  ) : (
    <span style={{ color: '#64748b', fontSize: 13 }}>
      {noneOption ? noneOption.label : placeholder}
    </span>
  );

  const searchField = (
    <input
      ref={(el) => {
        searchRef.current = el;
        if (typeof searchInputRef === 'function') searchInputRef(el);
        else if (searchInputRef) searchInputRef.current = el;
      }}
      type="text"
      value={query}
      onChange={(e) => setQuery(e.target.value)}
      placeholder={searchPlaceholder}
      aria-label={searchPlaceholder}
      spellCheck={false}
      style={{ width: '100%', marginBottom: 8, padding: '8px 10px', borderRadius: 8, border: '1px solid #475569', background: '#020617', color: '#e2e8f0', boxSizing: 'border-box' }}
    />
  );

  const optionsList = (
    <div
      role="listbox"
      id={listboxIdRef.current}
      aria-multiselectable="true"
      aria-label={ariaLabel}
      style={{ maxHeight: multiSelectListMaxHeight(inline), overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 2 }}
    >
      {showNoneRow ? (
        <label role="option" aria-selected={!selected.length} style={optionRowStyle}>
          <input type="checkbox" checked={!selected.length} onChange={() => onClear?.()} disabled={disabled} />
          <span>{noneOption.label}</span>
        </label>
      ) : null}
      {filtered.map((opt) => {
        const value = String(opt.value);
        const checked = selected.includes(value);
        return (
          <label key={value} role="option" aria-selected={checked} style={optionRowStyle}>
            <input type="checkbox" checked={checked} onChange={() => onToggle(opt.value)} disabled={disabled} />
            <span>{opt.label}</span>
            {typeof renderOptionMeta === 'function' ? renderOptionMeta(opt) : null}
          </label>
        );
      })}
      {!filtered.length ? (
        <div style={{ color: '#94a3b8', fontSize: 12, padding: '6px 4px' }}>
          {loading ? 'Searching…' : (optionList.length || (serverFiltered && String(query || '').trim()) ? noMatchLabel : emptyOptionsLabel)}
        </div>
      ) : null}
      {filtered.length && listFooter ? (
        <div style={{ color: '#94a3b8', fontSize: 12, padding: '6px 4px' }}>{listFooter}</div>
      ) : null}
    </div>
  );

  // Inline (always-open) variant: the field, search box and options list render
  // as static modal content instead of a collapsed dropdown popover, so several
  // options are visible immediately and only the list scrolls. Escape is left to
  // bubble to the enclosing modal. Used by the large taxonomy editors.
  if (inline) {
    return (
      <div ref={containerRef} className="msel-inline" style={{ display: 'flex', flexDirection: 'column', minHeight: 0 }}>
        <div
          aria-label={ariaLabel}
          style={{ ...fieldStyle, marginBottom: 8, cursor: disabled ? 'not-allowed' : 'default' }}
        >
          {chipsContent}
        </div>
        {searchField}
        {optionsList}
      </div>
    );
  }

  return (
    <div ref={containerRef} style={{ position: 'relative' }}>
      <div
        ref={triggerRef}
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxIdRef.current}
        aria-label={ariaLabel}
        aria-disabled={disabled || undefined}
        tabIndex={disabled ? -1 : 0}
        onClick={() => { if (!disabled) setOpen((v) => !v); }}
        onKeyDown={onTriggerKeyDown}
        style={fieldStyle}
      >
        {chipsContent}
        <span aria-hidden="true" style={{ marginLeft: 'auto', color: '#64748b', fontSize: 11, transform: open ? 'rotate(180deg)' : 'none', transition: 'transform 120ms' }}>▾</span>
      </div>

      {open ? (
        <div
          onKeyDown={onMenuKeyDown}
          style={{ position: 'absolute', top: 'calc(100% + 6px)', left: 0, right: 0, zIndex: 50, border: '1px solid #334155', borderRadius: 10, background: '#0b1220', boxShadow: '0 12px 32px rgba(2,6,23,0.5)', padding: 8 }}
        >
          {searchField}
          {optionsList}
        </div>
      ) : null}
    </div>
  );
}

function ThreatClassificationMultiSelect({
  value,
  onChange,
  options,
  inactiveOptions = [],
  disabled = false,
  inline = false,
  searchInputRef = null
}) {
  const selected = normalizeSelectedThreatClasses(value);
  const allOptions = mergeThreatClassificationPickerOptions(options, inactiveOptions);
  const pickerOptions = allOptions
    .filter((o) => o.value !== 'unknown')
    .map((o) => ({ value: o.value, label: o.label || formatThreatClassificationLabel(o.value) }));
  const inactiveValues = new Set((inactiveOptions || []).map((x) => x.value));

  function toggle(slug) {
    if (disabled) return;
    if (slug === 'unknown') {
      onChange([]);
      return;
    }
    onChange(toggleMultiSelectValue(selected, slug));
  }

  return (
    <SearchableMultiSelect
      selectedValues={selected}
      options={pickerOptions}
      onToggle={toggle}
      onClear={() => onChange([])}
      disabled={disabled}
      inline={inline}
      searchInputRef={searchInputRef}
      ariaLabel="Threat classifications"
      searchPlaceholder="Search classifications…"
      noneOption={{ label: 'Unknown' }}
      chipLabelFor={(slug) => pickerOptions.find((o) => o.value === String(slug))?.label || formatThreatClassificationLabel(slug)}
      renderOptionMeta={(opt) => (inactiveValues.has(opt.value)
        ? <span style={{ color: '#94a3b8', fontSize: 11 }}>Inactive</span>
        : null)}
    />
  );
}

function getThreatActorsFromSummary(summary) {
  if (Array.isArray(summary?.threat_actors) && summary.threat_actors.length) {
    return summary.threat_actors.filter((a) => a?.id || a?.name);
  }
  if (Array.isArray(summary?.threat_actor_ids) && summary.threat_actor_ids.length) {
    return summary.threat_actor_ids.map((id) => ({
      id,
      name: summary?.threat_actor_name || id
    }));
  }
  if (summary?.threat_actor_id) {
    return [{ id: summary.threat_actor_id, name: summary.threat_actor_name || summary.threat_actor_id }];
  }
  return [];
}

function renderAttributionLink({ href, children, style, 'aria-label': ariaLabel }) {
  return <Link to={href} style={style} aria-label={ariaLabel}>{children}</Link>;
}

function ThreatActorBadges({ actors, max = 8, onLinkToCatalog = null }) {
  return (
    <AttributionEntityBadges
      entities={actors}
      max={max}
      kind="threat_actor"
      hrefFor={(entity) => threatActorDetailHref(entity.id)}
      reportedAsFor={reportedAsLabels}
      renderLink={renderAttributionLink}
      onLinkToCatalog={onLinkToCatalog}
    />
  );
}

function MalwareFamilyBadges({ families, max = 8, onLinkToCatalog = null }) {
  return (
    <AttributionEntityBadges
      entities={families}
      max={max}
      kind="malware_family"
      hrefFor={(entity) => malwareFamilyDetailHref(entity.id)}
      reportedAsFor={reportedAsLabels}
      renderLink={renderAttributionLink}
      onLinkToCatalog={onLinkToCatalog}
    />
  );
}

function ThreatActorMultiSelect({
  value,
  onChange,
  options = [],
  disabled = false,
  inline = false,
  searchInputRef = null
}) {
  const selected = Array.isArray(value) ? value.map(String).filter(Boolean) : [];
  const optionList = Array.isArray(options) ? options : [];
  const pickerOptions = optionList.map((o) => ({ value: String(o.id), label: o.name || String(o.id) }));

  function toggle(id) {
    if (disabled) return;
    onChange(toggleMultiSelectValue(selected, id));
  }

  return (
    <SearchableMultiSelect
      selectedValues={selected}
      options={pickerOptions}
      onToggle={toggle}
      disabled={disabled}
      inline={inline}
      searchInputRef={searchInputRef}
      ariaLabel="Threat actors"
      placeholder="Select threat actors…"
      searchPlaceholder="Search threat actors…"
      emptyOptionsLabel="No threat actors available"
      chipLabelFor={(id) => pickerOptions.find((o) => o.value === String(id))?.label || String(id)}
    />
  );
}

/**
 * Malware family picker backed by server-side catalog search (the catalog holds
 * hundreds of MITRE ATT&CK families, so it is never preloaded). `selectedFamilies`
 * ({ id, name }) supplies chip labels for the current selection.
 */
function MalwareFamilyMultiSelect({
  value,
  onChange,
  selectedFamilies = [],
  disabled = false,
  inline = false,
  searchInputRef = null
}) {
  const selected = Array.isArray(value) ? value.map(String).filter(Boolean) : [];
  const [query, setQuery] = useState('');
  const [results, setResults] = useState([]);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [labels, setLabels] = useState(() => mergeMalwareFamilyLabels(new Map(), selectedFamilies));

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    const t = setTimeout(async () => {
      try {
        const { data } = await api.get('/malware-families', {
          params: buildMalwareFamilyPickerParams(query),
          signal: controller.signal
        });
        const items = Array.isArray(data?.malware_families) ? data.malware_families : [];
        setResults(items);
        setHasMore(Boolean(data?.has_more));
        setLabels((prev) => mergeMalwareFamilyLabels(prev, items));
        setLoadError('');
      } catch (err) {
        if (controller.signal.aborted) return;
        setResults([]);
        setHasMore(false);
        setLoadError(apiErrorMessage(err, 'Failed to search malware families'));
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }, query ? MALWARE_FAMILY_PICKER_DEBOUNCE_MS : 0);
    return () => {
      clearTimeout(t);
      controller.abort();
    };
  }, [query]);

  const pickerOptions = useMemo(() => toMalwareFamilyPickerOptions(results), [results]);

  function toggle(id) {
    if (disabled) return;
    onChange(toggleMultiSelectValue(selected, id));
  }

  return (
    <>
      <SearchableMultiSelect
        selectedValues={selected}
        options={pickerOptions}
        onToggle={toggle}
        disabled={disabled}
        inline={inline}
        searchInputRef={searchInputRef}
        onQueryChange={setQuery}
        serverFiltered
        loading={loading}
        listFooter={hasMore ? `Showing the first ${pickerOptions.length} matches — type to narrow the search.` : null}
        ariaLabel="Malware families"
        placeholder="Select malware families…"
        searchPlaceholder="Search by name, alias or ATT&CK ID…"
        noMatchLabel="No matching malware families"
        emptyOptionsLabel="No malware families available — create them under Threat Intelligence → Malware Families"
        renderOptionMeta={(opt) => (opt.attackId ? (
          <span style={{ marginLeft: 'auto', color: '#64748b', fontSize: 11, whiteSpace: 'nowrap' }}>{opt.attackId}</span>
        ) : null)}
        chipLabelFor={(id) => labels.get(String(id)) || pickerOptions.find((o) => o.value === String(id))?.chipLabel || String(id)}
      />
      {loadError ? <div style={{ color: '#fca5a5', fontSize: 13 }}>{loadError}</div> : null}
    </>
  );
}

const EMPTY_IOC_SOURCE_FORM = {
  name: '',
  description: '',
  default_confidence: '',
  default_threat_classification: '',
  default_expire_policy: 'never',
  default_expire_days: '',
  color: '',
  active: true
};

function TagManagerPage() {
  const { isAdmin } = useSession();
  const requestConfirm = useAppConfirm();
  const [searchParams, setSearchParams] = useSearchParams();
  const ui = PUBLISHED_FEEDS_UI;
  const initial = useMemo(() => parseTagManagerUrlState(searchParams), []);
  const [tags, setTags] = useState([]);
  const [pagination, setPagination] = useState({
    page: initial.page,
    page_size: TAG_MANAGER_PAGE_SIZE,
    total_items: 0,
    total_pages: 1,
    has_previous: false,
    has_next: false
  });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [showInactive, setShowInactive] = useState(initial.showInactive);
  const [page, setPage] = useState(initial.page);
  const [searchInput, setSearchInput] = useState(initial.search);
  const [search, setSearch] = useState(initial.search.trim());
  const [showFormModal, setShowFormModal] = useState(false);
  const [editingTag, setEditingTag] = useState(null);
  const [form, setForm] = useState(EMPTY_TAG_FORM);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState('');
  const requestSeqRef = useRef(0);
  const abortRef = useRef(null);
  const tagNameRef = useRef(null);

  const load = useCallback(async () => {
    if (!isAdmin) return;
    const seq = ++requestSeqRef.current;
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError('');
    try {
      const params = buildTagManagerQueryParams({ page, search, showInactive });
      const { data } = await api.get('/admin/tags', { params, signal: controller.signal });
      if (seq !== requestSeqRef.current) return;
      const items = Array.isArray(data?.items) ? data.items : [];
      const pag = data?.pagination || {
        page,
        page_size: TAG_MANAGER_PAGE_SIZE,
        total_items: items.length,
        total_pages: 1,
        has_previous: false,
        has_next: false
      };
      setTags(items);
      setPagination(pag);
      const clamped = clampTagManagerPage(page, pag.total_items, TAG_MANAGER_PAGE_SIZE);
      if (clamped !== page) setPage(clamped);
    } catch (err) {
      if (err?.code === 'ERR_CANCELED' || err?.name === 'CanceledError' || err?.name === 'AbortError') return;
      if (seq !== requestSeqRef.current) return;
      setTags([]);
      setPagination({
        page: 1,
        page_size: TAG_MANAGER_PAGE_SIZE,
        total_items: 0,
        total_pages: 1,
        has_previous: false,
        has_next: false
      });
      setError(apiErrorMessage(err, 'Failed to load tags'));
    } finally {
      if (seq === requestSeqRef.current) setLoading(false);
    }
  }, [isAdmin, page, search, showInactive]);

  useEffect(() => {
    load().catch(() => {});
    return () => {
      if (abortRef.current) abortRef.current.abort();
    };
  }, [load]);

  useEffect(() => {
    const t = setTimeout(() => {
      const next = searchInput.trim();
      setSearch((prev) => {
        if (prev === next) return prev;
        setPage(1);
        return next;
      });
    }, TAG_MANAGER_SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(t);
  }, [searchInput]);

  useEffect(() => {
    setSearchParams(buildTagManagerUrlSearchParams({ page, search, showInactive }), { replace: true });
  }, [page, search, showInactive, setSearchParams]);

  function openCreateModal() {
    setEditingTag(null);
    setForm(EMPTY_TAG_FORM);
    setFormError('');
    setShowFormModal(true);
  }

  function openEditModal(tag) {
    setEditingTag(tag);
    setForm(buildTagFormFromTag(tag));
    setFormError('');
    setShowFormModal(true);
  }

  async function submitForm(e) {
    e.preventDefault();
    if (!isAdmin) return;
    setSaving(true);
    setFormError('');
    try {
      if (editingTag?.id) {
        await api.put(`/admin/tags/${editingTag.id}`, buildTagSavePayload({ editingTag, form }));
      } else {
        const { data, status } = await api.post('/admin/tags', buildTagSavePayload({ editingTag, form }));
        if (status === 200 && data?.existing) {
          setFormError(`Tag "${data?.tag?.name || form.name}" already exists and will be reused.`);
          await load();
          setShowFormModal(false);
          setEditingTag(null);
          setForm(EMPTY_TAG_FORM);
          setSaving(false);
          return;
        }
      }
      setShowFormModal(false);
      setEditingTag(null);
      setForm(EMPTY_TAG_FORM);
      await load();
    } catch (err) {
      const code = err?.response?.data?.code;
      if (code === 'TAG_INACTIVE') {
        setFormError(err?.response?.data?.message || 'A disabled tag with this name already exists. Enable it instead.');
      } else {
        setFormError(apiErrorMessage(err, editingTag ? 'Update failed' : 'Create failed'));
      }
    } finally {
      setSaving(false);
    }
  }

  async function disableTag(tag) {
    if (!tag?.id || !isAdmin) return;
    const ok = await requestConfirm({
      title: 'Disable tag?',
      description: `Disable tag "${tag.name}"? It will be hidden on IOC details and removed from pickers. Existing assignments are kept and will reappear if you enable the tag again.`,
      variant: 'warning',
      confirmLabel: 'Disable'
    });
    if (!ok) return;
    setError('');
    try {
      await api.delete(`/admin/tags/${tag.id}`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Disable failed'));
    }
  }

  async function enableTag(tag) {
    if (!tag?.id || !isAdmin) return;
    setError('');
    try {
      await api.put(`/admin/tags/${tag.id}`, { is_active: true });
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Enable failed'));
    }
  }

  const showingLabel = formatTagManagerShowingLabel({
    page: pagination.page,
    pageSize: pagination.page_size || TAG_MANAGER_PAGE_SIZE,
    totalItems: pagination.total_items
  });

  if (!isAdmin) {
    return (
      <AppShell>
        <section style={ui.section}>
          <h1 style={ui.pageTitle}>Tag Manager</h1>
          <p style={ui.pageSub}>Admin access required.</p>
        </section>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <section style={ui.section}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h1 style={ui.pageTitle}>Tag Manager</h1>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <label style={ui.checkLabel}>
              <input
                type="checkbox"
                checked={showInactive}
                onChange={(e) => {
                  setShowInactive(e.target.checked);
                  setPage(1);
                }}
              />
              Show inactive
            </label>
            <button type="button" style={ui.btnPrimary} onClick={openCreateModal}>Add Tag</button>
          </div>
        </div>

        <div style={{ marginTop: 14, maxWidth: 420 }}>
          <input
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            style={ui.input}
            placeholder="Search tags..."
            aria-label="Search tags"
          />
        </div>

        {error ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{error}</div> : null}

        <div style={{ marginTop: 16, overflowX: 'auto' }}>
          <table className="ioc-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                {TAG_MANAGER_TABLE_COLUMNS.map((col) => <th key={col} style={ui.th}>{col}</th>)}
              </tr>
            </thead>
            <tbody>
              {loading && !tags.length ? (
                <tr><td colSpan={TAG_MANAGER_TABLE_COLUMNS.length} style={ui.td}>Loading…</td></tr>
              ) : !tags.length ? (
                <tr><td colSpan={TAG_MANAGER_TABLE_COLUMNS.length} style={{ ...ui.td, padding: 0 }}>
                  <EmptyState
                    title="No tags yet"
                    description="Create a tag to start organizing IOCs."
                    ctaLabel="Add Tag"
                    canWrite={isAdmin}
                    onCta={openCreateModal}
                  />
                </td></tr>
              ) : tags.map((tag) => {
                const sourceCell = formatTagSourcesCell(tag.sources || []);
                return (
                <tr key={tag.id} style={loading ? { opacity: 0.72 } : undefined}>
                  <td style={ui.td}>
                    <div style={{ fontWeight: 600 }}>{tag.name}</div>
                    <div style={{ fontSize: 11, color: '#64748b' }}>{tag.slug || tag.name}</div>
                  </td>
                  <td style={{ ...ui.td, maxWidth: 220, whiteSpace: 'normal' }} title={sourceCell.title}>
                    {sourceCell.text}
                  </td>
                  <td style={{ ...ui.td, maxWidth: 280, whiteSpace: 'normal' }}>
                    {tag.description || '—'}
                    {(String(tag.description || '').includes('legacy-migrated') || tag.is_active === false) ? (
                      <div style={{ fontSize: 11, color: '#94a3b8', marginTop: 4, fontStyle: 'italic' }}>
                        Legacy migrated tag — use Threat Classification or Threat Actor fields instead.
                      </div>
                    ) : null}
                  </td>
                  <td style={ui.td}>{tag.is_active ? 'Yes' : 'No'}</td>
                  <td style={ui.td}>
                    <button type="button" style={ui.btnCompact} onClick={() => openEditModal(tag)}>Edit</button>
                    {tag.is_active ? (
                      <button type="button" style={{ ...ui.btnCompact, marginLeft: 6 }} onClick={() => disableTag(tag).catch(() => {})}>Disable</button>
                    ) : (
                      <button type="button" style={{ ...ui.btnCompact, marginLeft: 6 }} onClick={() => enableTag(tag).catch(() => {})}>Enable</button>
                    )}
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {pagination.total_items > 0 ? (
          <div style={{
            marginTop: 14,
            display: 'flex',
            flexWrap: 'wrap',
            gap: 10,
            alignItems: 'center',
            justifyContent: 'space-between',
            color: '#94a3b8',
            fontSize: 13
          }}
          >
            <div>{showingLabel}{loading ? ' · Updating…' : ''}</div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <button
                type="button"
                style={ui.btn}
                disabled={!pagination.has_previous || loading}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </button>
              <span style={{ color: '#e2e8f0', fontWeight: 600 }}>
                Page {pagination.page} of {pagination.total_pages}
              </span>
              <button
                type="button"
                style={ui.btn}
                disabled={!pagination.has_next || loading}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        ) : null}
      </section>

      {showFormModal ? (
        <ModalOverlay
          size="sm"
          title={editingTag ? 'Edit Tag' : 'Add Tag'}
          onClose={saving ? undefined : () => setShowFormModal(false)}
          initialFocusRef={tagNameRef}
          footer={(
            <>
              <button
                type="button"
                className={buttonClassName({ variant: 'secondary' })}
                data-modal-cancel
                onClick={() => setShowFormModal(false)}
                disabled={saving}
              >
                Cancel
              </button>
              <button
                type="submit"
                form="tag-form"
                className={buttonClassName({ variant: 'primary' })}
                disabled={saving}
              >
                {saving ? 'Saving…' : (editingTag ? 'Save Changes' : 'Create Tag')}
              </button>
            </>
          )}
        >
          <form id="tag-form" onSubmit={submitForm} noValidate>
            <FeedFormField ui={ui} label="Name" fullWidth required={!editingTag}>
              <input
                ref={tagNameRef}
                required={!editingTag}
                value={form.name}
                onChange={(e) => setForm((x) => ({ ...x, name: e.target.value }))}
                style={{ ...ui.input, ...(editingTag ? { opacity: 0.75, cursor: 'not-allowed' } : null) }}
                placeholder="e.g. ransomware"
                readOnly={Boolean(editingTag)}
                disabled={Boolean(editingTag)}
              />
              {editingTag ? (
                <span style={{ ...ui.helper, display: 'block', marginTop: 6 }}>
                  Tag name cannot be renamed here. Disable and create a new tag if needed.
                </span>
              ) : null}
            </FeedFormField>
            <FeedFormField ui={ui} label="Description" fullWidth>
              <textarea value={form.description} onChange={(e) => setForm((x) => ({ ...x, description: e.target.value }))} style={ui.textarea} placeholder="Optional description" />
              <span style={{ ...ui.helper, display: 'block', marginTop: 6 }}>
                Do not use tags for threat classifications or threat actors — those are managed under Administration → Threat Actors and the IOC threat classification field.
              </span>
            </FeedFormField>
            <FeedFormField ui={ui} label="Active" fullWidth>
              <label style={ui.checkLabel}>
                <input type="checkbox" checked={form.is_active} onChange={(e) => setForm((x) => ({ ...x, is_active: e.target.checked }))} />
                Tag is active
              </label>
            </FeedFormField>
            {formError ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{formError}</div> : null}
          </form>
        </ModalOverlay>
      ) : null}
    </AppShell>
  );
}

function slugifyThreatClassificationName(name) {
  return String(name || '')
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
    .replace(/[^a-z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

const EMPTY_THREAT_CLASSIFICATION_FORM = {
  name: '',
  slug: '',
  description: '',
  active: true
};

function ThreatClassificationManagerPage() {
  const { isAdmin } = useSession();
  const requestConfirm = useAppConfirm();
  const ui = PUBLISHED_FEEDS_UI;
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [showInactive, setShowInactive] = useState(true);
  const [showFormModal, setShowFormModal] = useState(false);
  const [editingItem, setEditingItem] = useState(null);
  const [form, setForm] = useState(EMPTY_THREAT_CLASSIFICATION_FORM);
  const [saving, setSaving] = useState(false);
  const [reordering, setReordering] = useState(false);
  const [formError, setFormError] = useState('');
  const [slugTouched, setSlugTouched] = useState(false);
  const tcNameRef = useRef(null);

  const load = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setError('');
    try {
      // Always load inactive so reorder payloads stay complete when "Show inactive" is off.
      const { data } = await api.get('/admin/threat-classifications', { params: { include_inactive: true } });
      setItems(sortThreatClassificationsForDisplay(
        Array.isArray(data?.threat_classifications) ? data.threat_classifications : []
      ));
    } catch (err) {
      setItems([]);
      setError(apiErrorMessage(err, 'Failed to load threat classifications'));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  const visibleItems = useMemo(() => {
    const sorted = sortThreatClassificationsForDisplay(items);
    return showInactive ? sorted : sorted.filter((item) => item.active !== false);
  }, [items, showInactive]);

  function openCreateModal() {
    setEditingItem(null);
    setForm(EMPTY_THREAT_CLASSIFICATION_FORM);
    setSlugTouched(false);
    setFormError('');
    setShowFormModal(true);
  }

  function openEditModal(item) {
    setEditingItem(item);
    setForm({
      name: item?.name || '',
      slug: item?.slug || '',
      description: item?.description || '',
      active: item?.active !== false
    });
    setSlugTouched(true);
    setFormError('');
    setShowFormModal(true);
  }

  async function submitForm(e) {
    e.preventDefault();
    if (!isAdmin) return;
    setSaving(true);
    setFormError('');
    try {
      const payload = {
        name: form.name.trim(),
        slug: form.slug.trim(),
        description: form.description,
        active: form.active
      };
      if (editingItem?.id) {
        await api.patch(`/admin/threat-classifications/${editingItem.id}`, payload);
      } else {
        await api.post('/admin/threat-classifications', payload);
      }
      setShowFormModal(false);
      setEditingItem(null);
      setForm(EMPTY_THREAT_CLASSIFICATION_FORM);
      await load();
    } catch (err) {
      setFormError(apiErrorMessage(err, editingItem ? 'Update failed' : 'Create failed'));
    } finally {
      setSaving(false);
    }
  }

  async function disableItem(item) {
    if (!item?.id || !isAdmin || reordering) return;
    if (item.slug === 'unknown') {
      setError('Unknown classification cannot be disabled.');
      return;
    }
    const ok = await requestConfirm({
      title: 'Disable classification?',
      description: `Disable classification "${item.name}"? Existing IOC assignments will remain visible, but it will no longer appear in pickers.`,
      variant: 'warning',
      confirmLabel: 'Disable'
    });
    if (!ok) return;
    setError('');
    try {
      await api.patch(`/admin/threat-classifications/${item.id}/disable`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Disable failed'));
    }
  }

  async function enableItem(item) {
    if (!item?.id || !isAdmin || reordering) return;
    setError('');
    try {
      await api.patch(`/admin/threat-classifications/${item.id}/enable`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Enable failed'));
    }
  }

  async function handleReorder(nextVisible) {
    if (!isAdmin || reordering) return;
    const previous = items;
    const merged = mergeVisibleThreatClassificationOrder(items, nextVisible, showInactive);
    setItems(merged);
    setReordering(true);
    setError('');
    try {
      const { data } = await api.post(
        '/admin/threat-classifications/reorder',
        buildThreatClassificationReorderPayload(merged)
      );
      const next = Array.isArray(data?.threat_classifications) ? data.threat_classifications : merged;
      setItems(sortThreatClassificationsForDisplay(next));
    } catch (err) {
      setItems(previous);
      setError(apiErrorMessage(err, 'Failed to save classification order'));
    } finally {
      setReordering(false);
    }
  }

  if (!isAdmin) {
    return (
      <AppShell>
        <section style={ui.section}>
          <h1 style={ui.pageTitle}>Threat Classifications</h1>
          <p style={ui.pageSub}>Admin access required.</p>
        </section>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <section style={ui.section}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h1 style={ui.pageTitle}>Threat Classifications</h1>
            <p style={ui.pageSub}>Drag rows to control picker and list sorting. Unknown is always first, active, and cannot be disabled.</p>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <label style={ui.checkLabel}>
              <input type="checkbox" checked={showInactive} onChange={(e) => setShowInactive(e.target.checked)} disabled={reordering} />
              Show inactive
            </label>
            <button type="button" style={ui.btnPrimary} onClick={openCreateModal} disabled={reordering}>Add Classification</button>
          </div>
        </div>

        {error ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }} role="alert">{error}</div> : null}

        <ThreatClassificationSortableTable
          items={visibleItems}
          ui={ui}
          loading={loading}
          reordering={reordering}
          onReorder={handleReorder}
          onEdit={openEditModal}
          onDisable={(item) => { disableItem(item).catch(() => {}); }}
          onEnable={(item) => { enableItem(item).catch(() => {}); }}
          emptyState={(
            <EmptyState
              title="No classifications yet"
              description="Create a classification to categorize threats."
              ctaLabel="Add Classification"
              canWrite={isAdmin}
              onCta={openCreateModal}
            />
          )}
        />
      </section>

      {showFormModal ? (
        <ModalOverlay
          size="sm"
          title={editingItem ? 'Edit Threat Classification' : 'Add Threat Classification'}
          onClose={saving ? undefined : () => setShowFormModal(false)}
          initialFocusRef={tcNameRef}
          footer={(
            <>
              <button
                type="button"
                className={buttonClassName({ variant: 'secondary' })}
                data-modal-cancel
                onClick={() => setShowFormModal(false)}
                disabled={saving}
              >
                Cancel
              </button>
              <button
                type="submit"
                form="threat-classification-form"
                className={buttonClassName({ variant: 'primary' })}
                disabled={saving}
              >
                {saving ? 'Saving…' : (editingItem ? 'Save Changes' : 'Create Classification')}
              </button>
            </>
          )}
        >
          <form id="threat-classification-form" onSubmit={submitForm} noValidate>
            <FeedFormField ui={ui} label="Name" fullWidth required>
              <input
                ref={tcNameRef}
                required
                value={form.name}
                onChange={(e) => {
                  const name = e.target.value;
                  setForm((x) => ({
                    ...x,
                    name,
                    slug: !slugTouched && !editingItem ? slugifyThreatClassificationName(name) : x.slug
                  }));
                }}
                style={ui.input}
                placeholder="e.g. Phishing"
              />
            </FeedFormField>
            <FeedFormField ui={ui} label="Slug" helper="Lowercase snake_case. Used in API/DB." fullWidth required>
              <input
                required
                value={form.slug}
                disabled={editingItem?.slug === 'unknown'}
                onChange={(e) => {
                  setSlugTouched(true);
                  setForm((x) => ({ ...x, slug: slugifyThreatClassificationName(e.target.value) }));
                }}
                style={ui.input}
                placeholder="phishing"
              />
            </FeedFormField>
            <FeedFormField ui={ui} label="Description" fullWidth>
              <textarea value={form.description} onChange={(e) => setForm((x) => ({ ...x, description: e.target.value }))} style={ui.textarea} placeholder="Optional description" />
            </FeedFormField>
            {editingItem?.system_default && Array.isArray(editingItem?.mitre_attack) && editingItem.mitre_attack.length ? (
              <FeedFormField ui={ui} label="MITRE ATT&CK" helper="Curated reference mappings for built-in classifications." fullWidth>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {editingItem.mitre_attack.map((item) => (
                    <a
                      key={item.id}
                      href={item.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        padding: '4px 8px',
                        borderRadius: 6,
                        fontSize: 12,
                        fontWeight: 600,
                        background: 'rgba(30, 58, 138, 0.35)',
                        color: '#93c5fd',
                        border: '1px solid #1d4ed8',
                        textDecoration: 'none'
                      }}
                    >
                      {item.id}{item.name ? ` — ${item.name}` : ''}
                    </a>
                  ))}
                </div>
              </FeedFormField>
            ) : null}
            <FeedFormField ui={ui} label="Active" fullWidth>
              <label style={ui.checkLabel}>
                <input type="checkbox" checked={form.active} disabled={editingItem?.slug === 'unknown'} onChange={(e) => setForm((x) => ({ ...x, active: e.target.checked }))} />
                Classification is active
              </label>
            </FeedFormField>
            {formError ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{formError}</div> : null}
          </form>
        </ModalOverlay>
      ) : null}
    </AppShell>
  );
}

function ThreatActorIocsPage() {
  const ui = PUBLISHED_FEEDS_UI;
  const { actorId } = useParams();
  const [searchParams, setSearchParams] = useSearchParams();
  const [state, setState] = useState(() => parseDiscoveryUrlState(searchParams));
  const [searchInput, setSearchInput] = useState(state.q);
  const [actor, setActor] = useState(null);
  const [summary, setSummary] = useState(null);
  const [items, setItems] = useState([]);
  const [pagination, setPagination] = useState({ total: 0, has_more: false });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const seqRef = useRef(0);

  const update = useCallback((patch) => {
    setState((prev) => ({ ...prev, page: 1, ...patch }));
  }, []);

  useEffect(() => {
    const t = setTimeout(() => {
      const next = searchInput.trim();
      setState((prev) => (prev.q === next ? prev : { ...prev, q: next, page: 1 }));
    }, 300);
    return () => clearTimeout(t);
  }, [searchInput]);

  useEffect(() => {
    setSearchParams(buildDiscoveryUrlSearchParams(state), { replace: true });
  }, [state, setSearchParams]);

  useEffect(() => {
    if (!actorId) return undefined;
    const controller = new AbortController();
    api.get(`/threat-actors/${encodeURIComponent(actorId)}`, { params: { lifecycle: state.lifecycle }, signal: controller.signal })
      .then(({ data }) => {
        setActor(data?.threat_actor || null);
        setSummary(data?.summary || null);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setActor(null);
        setError(apiErrorMessage(err, 'Failed to load threat actor'));
      });
    return () => controller.abort();
  }, [actorId, state.lifecycle]);

  useEffect(() => {
    if (!actorId) {
      setLoading(false);
      return undefined;
    }
    const seq = ++seqRef.current;
    const controller = new AbortController();
    setLoading(true);
    setError('');
    const params = buildDiscoveryQueryParams(state);
    api.get(`/threat-actors/${encodeURIComponent(actorId)}/iocs`, { params: { ...params, summary: 'false' }, signal: controller.signal })
      .then(({ data }) => {
        if (seq !== seqRef.current) return;
        setItems(Array.isArray(data?.items) ? data.items : []);
        setPagination(data?.pagination || { total: 0, has_more: false });
      })
      .catch((err) => {
        if (controller.signal.aborted || seq !== seqRef.current) return;
        setItems([]);
        setPagination({ total: 0, has_more: false });
        setError(apiErrorMessage(err, 'Failed to load associated IOCs'));
      })
      .finally(() => {
        if (seq === seqRef.current) setLoading(false);
      });
    return () => controller.abort();
  }, [actorId, state]);

  const title = actor?.name || 'Threat Actor';
  const total = Number(pagination?.total || 0);
  const pageSize = THREAT_ACTOR_DISCOVERY_PAGE_SIZE;
  const from = total ? (state.page - 1) * pageSize + 1 : 0;
  const to = Math.min(state.page * pageSize, total);
  const byType = summary?.by_type ? Object.entries(summary.by_type) : [];
  const filtersActive = state.scope !== 'all' || state.type || state.status !== 'all' || state.q;

  return (
    <AppShell>
      <section style={ui.section} className="ta-discovery-page">
        <div style={{ fontSize: 13, marginBottom: 8 }}>
          <Link to="/administration/threat-actors" style={{ color: '#93c5fd', textDecoration: 'none' }}>← Threat Actors</Link>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', gap: 10 }}>
          <h1 style={{ ...ui.pageTitle, overflowWrap: 'anywhere' }}>{title}</h1>
          {actor && actor.active === false ? (
            <span style={{ ...MF_DISCOVERY_PILL, color: '#94a3b8', background: '#1e293b', border: '1px solid #475569' }}>Inactive</span>
          ) : null}
        </div>
        {actor ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginTop: 6, fontSize: 13, color: '#94a3b8' }}>
            {actor.aliases?.length ? <div style={{ overflowWrap: 'anywhere' }}>Aliases: {actor.aliases.join(', ')}</div> : null}
            {actor.description ? <CatalogDescription text={actor.description} /> : null}
          </div>
        ) : null}

        {summary ? (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, marginTop: 16 }}>
            <MalwareFamilyStat label="Unique IOCs" value={summary.all_unique} hint="Direct, Context and Analyst relationships, deduplicated by IOC (an IOC in several scopes counts once)" />
            <MalwareFamilyStat label="OTX Pulses" value={summary.otx_pulses} hint="Distinct AlienVault OTX Pulses supporting the source-reported associations" />
            {byType.length ? (
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 6, padding: '10px 14px', border: '1px solid #334155', borderRadius: 10, background: '#0b1220' }}>
                {byType.map(([t, n]) => (
                  <span key={t} style={{ ...MF_DISCOVERY_PILL, color: '#cbd5e1', background: '#1e293b', border: '1px solid #334155' }}>{t} {Number(n).toLocaleString('en-US')}</span>
                ))}
              </div>
            ) : null}
          </div>
        ) : null}

        <div className="ta-discovery-toolbar" style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center', marginTop: 16 }}>
          <RelationshipScopeFilter value={state.scope} summary={summary} onChange={(scope) => update({ scope })} buttonStyle={ui.btnCompact} />
          <select aria-label="IOC type" value={state.type} onChange={(e) => update({ type: e.target.value })} style={{ ...ui.input, width: 'auto' }}>
            {DISCOVERY_TYPE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
          <select aria-label="IOC status" value={state.status} onChange={(e) => update({ status: e.target.value })} style={{ ...ui.input, width: 'auto' }}>
            {DISCOVERY_STATUS_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
          <label style={ui.checkLabel} title="Withdrawn or stale source assertions only (never mixed into current results)">
            <input
              type="checkbox"
              checked={state.lifecycle === 'historical'}
              onChange={(e) => update({ lifecycle: e.target.checked ? 'historical' : 'current', scope: e.target.checked && state.scope === 'analyst' ? 'all' : state.scope })}
            />
            Historical evidence
          </label>
          <input
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Filter IOC value…"
            aria-label="Filter IOC value"
            style={{ ...ui.input, flex: '1 1 200px', maxWidth: 320 }}
          />
        </div>

        {error ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{error}</div> : null}

        <div className="ta-discovery-table-wrap" style={{ marginTop: 12, overflowX: 'auto' }}>
          <table className="ioc-table ta-discovery-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th style={ui.th}>IOC</th>
                <th style={ui.th}>Type</th>
                <th style={ui.th}>Status</th>
                <th className="ta-discovery-col-secondary" style={ui.th}>Confidence</th>
                <th className="ta-discovery-col-secondary" style={ui.th}>Source</th>
                <th style={ui.th}>Relationship</th>
                <th className="ta-discovery-col-secondary" style={ui.th}>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {loading && !items.length ? (
                <tr><td colSpan={7} style={ui.td}>Loading…</td></tr>
              ) : !items.length ? (
                <tr><td colSpan={7} style={{ ...ui.td, padding: 0 }}>
                  <EmptyState
                    title={filtersActive ? 'No matching IOCs' : 'No associated IOCs'}
                    description={filtersActive
                      ? 'Try different filters.'
                      : 'No analyst attribution or current source assertion links an IOC to this threat actor.'}
                  />
                </td></tr>
              ) : items.map((item) => {
                const row = item.ioc || {};
                const status = String(row.lifecycle_status || item.status || 'active').toLowerCase();
                const confidence = row.confidence_effective || item.confidence || null;
                const sourceLabel = row.display_source || (item.source_names && item.source_names[0]) || '—';
                const sourceExtra = Number(row.display_source_extra || 0);
                const ev = formatDiscoveryEvidence(item, actor?.name || null);
                const firstEvidence = item.evidence?.[0] || null;
                return (
                  <tr key={`${item.type}|${item.value}`}>
                    <td style={{ ...ui.td, whiteSpace: 'normal', overflowWrap: 'anywhere', wordBreak: 'break-word', lineHeight: 1.35 }}>
                      <IocLink publicId={item.public_id}>{item.value}</IocLink>
                    </td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>{item.type}</td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>{iocStatusBadge(status)}</td>
                    <td className="ta-discovery-col-secondary" style={ui.td}>
                      {confidence ? <span style={confidenceBadgeStyle(confidence)}>{confidence}</span> : '—'}
                    </td>
                    <td className="ta-discovery-col-secondary" style={{ ...ui.td, overflowWrap: 'anywhere' }}>
                      {sourceLabel}{sourceExtra > 0 ? <span style={{ color: '#94a3b8' }}> +{sourceExtra}</span> : null}
                    </td>
                    <td style={ui.td}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-start' }}>
                        <RelationshipScopePills scopes={item.relationship_scopes} associationKinds={item.association_kinds} />
                      </div>
                    </td>
                    <td className="ta-discovery-col-secondary" style={{ ...ui.td, fontSize: 12, color: '#94a3b8', overflowWrap: 'anywhere', lineHeight: 1.4 }}>
                      {ev.reportedAs.length ? <div>Reported as: <span style={{ color: '#e2e8f0' }}>{ev.reportedAs.join(', ')}</span></div> : null}
                      {ev.referenceLabel ? <div>{ev.referenceLabel}</div> : null}
                      {firstEvidence?.evidence_title ? (
                        <div>
                          {firstEvidence.evidence_url
                            ? <a href={firstEvidence.evidence_url} target="_blank" rel="noopener noreferrer" style={{ color: '#93c5fd' }}>{firstEvidence.evidence_title}</a>
                            : firstEvidence.evidence_title}
                        </div>
                      ) : null}
                      {!ev.reportedAs.length && !ev.referenceLabel && !firstEvidence ? '—' : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {total > 0 ? (
          <div style={{ marginTop: 14, display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center', justifyContent: 'space-between', color: '#94a3b8', fontSize: 13 }}>
            <div>{`Showing ${from}–${to} of ${total.toLocaleString('en-US')} unique IOCs`}{loading ? ' · Updating…' : ''}</div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button type="button" style={ui.btnCompact} disabled={state.page <= 1 || loading} onClick={() => setState((p) => ({ ...p, page: Math.max(1, p.page - 1) }))}>Previous</button>
              <button type="button" style={ui.btnCompact} disabled={!pagination?.has_more || loading} onClick={() => setState((p) => ({ ...p, page: p.page + 1 }))}>Next</button>
            </div>
          </div>
        ) : null}
      </section>
    </AppShell>
  );
}

function ThreatActorManagerPage() {
  const { isAdmin } = useSession();
  const requestConfirm = useAppConfirm();
  const [searchParams, setSearchParams] = useSearchParams();
  const ui = PUBLISHED_FEEDS_UI;
  const initial = useMemo(() => parseThreatActorManagerUrlState(searchParams), []);
  const [actors, setActors] = useState([]);
  const [pagination, setPagination] = useState({
    page: initial.page,
    page_size: THREAT_ACTOR_MANAGER_PAGE_SIZE,
    total_items: 0,
    total_pages: 1,
    has_previous: false,
    has_next: false
  });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [showInactive, setShowInactive] = useState(initial.showInactive);
  const [page, setPage] = useState(initial.page);
  const [searchInput, setSearchInput] = useState(initial.search);
  const [search, setSearch] = useState(initial.search.trim());
  const [showFormModal, setShowFormModal] = useState(false);
  const [editingActor, setEditingActor] = useState(null);
  const [form, setForm] = useState(EMPTY_THREAT_ACTOR_FORM);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState('');
  const [descriptionModalActor, setDescriptionModalActor] = useState(null);
  const requestSeqRef = useRef(0);
  const abortRef = useRef(null);
  const actorNameRef = useRef(null);

  const load = useCallback(async () => {
    if (!isAdmin) return;
    const seq = ++requestSeqRef.current;
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError('');
    try {
      const params = buildThreatActorManagerQueryParams({ page, search, showInactive });
      const { data } = await api.get('/admin/threat-actors', { params, signal: controller.signal });
      if (seq !== requestSeqRef.current) return;
      const items = Array.isArray(data?.threat_actors) ? data.threat_actors : [];
      const pag = data?.pagination || {
        page,
        page_size: THREAT_ACTOR_MANAGER_PAGE_SIZE,
        total_items: items.length,
        total_pages: 1,
        has_previous: false,
        has_next: false
      };
      setActors(items);
      setPagination(pag);
      const clamped = clampThreatActorManagerPage(page, pag.total_items, THREAT_ACTOR_MANAGER_PAGE_SIZE);
      if (clamped !== page) setPage(clamped);
    } catch (err) {
      if (err?.code === 'ERR_CANCELED' || err?.name === 'CanceledError' || err?.name === 'AbortError') return;
      if (seq !== requestSeqRef.current) return;
      setActors([]);
      setPagination({
        page: 1,
        page_size: THREAT_ACTOR_MANAGER_PAGE_SIZE,
        total_items: 0,
        total_pages: 1,
        has_previous: false,
        has_next: false
      });
      setError(apiErrorMessage(err, 'Failed to load threat actors'));
    } finally {
      if (seq === requestSeqRef.current) setLoading(false);
    }
  }, [isAdmin, page, search, showInactive]);

  useEffect(() => {
    load().catch(() => {});
    return () => {
      if (abortRef.current) abortRef.current.abort();
    };
  }, [load]);

  useEffect(() => {
    const t = setTimeout(() => {
      const next = searchInput.trim();
      setSearch((prev) => {
        if (prev === next) return prev;
        setPage(1);
        return next;
      });
    }, THREAT_ACTOR_MANAGER_SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(t);
  }, [searchInput]);

  useEffect(() => {
    setSearchParams(buildThreatActorManagerUrlSearchParams({ page, search, showInactive }), { replace: true });
  }, [page, search, showInactive, setSearchParams]);

  const showingLabel = formatThreatActorManagerShowingLabel({
    page: pagination.page,
    pageSize: pagination.page_size || THREAT_ACTOR_MANAGER_PAGE_SIZE,
    totalItems: pagination.total_items
  });

  function openCreateModal() {
    setEditingActor(null);
    setForm(EMPTY_THREAT_ACTOR_FORM);
    setFormError('');
    setShowFormModal(true);
  }

  function openEditModal(actor) {
    setEditingActor(actor);
    setForm({
      name: actor?.name || '',
      aliases: formatThreatActorAliases(actor?.aliases) === '—' ? '' : formatThreatActorAliases(actor?.aliases),
      description: actor?.description || '',
      active: actor?.active !== false
    });
    setFormError('');
    setShowFormModal(true);
  }

  async function submitForm(e) {
    e.preventDefault();
    if (!isAdmin) return;
    setSaving(true);
    setFormError('');
    try {
      const payload = {
        name: form.name.trim(),
        aliases: form.aliases,
        description: form.description,
        active: form.active
      };
      if (editingActor?.id) {
        await api.patch(`/admin/threat-actors/${editingActor.id}`, payload);
      } else {
        await api.post('/admin/threat-actors', payload);
      }
      setShowFormModal(false);
      setEditingActor(null);
      setForm(EMPTY_THREAT_ACTOR_FORM);
      await load();
    } catch (err) {
      setFormError(apiErrorMessage(err, editingActor ? 'Update failed' : 'Create failed'));
    } finally {
      setSaving(false);
    }
  }

  async function disableActor(actor) {
    if (!actor?.id || !isAdmin) return;
    const ok = await requestConfirm({
      title: 'Disable threat actor?',
      description: `Disable threat actor "${actor.name}"? Existing IOC assignments will remain visible, but the actor will no longer appear in pickers.`,
      variant: 'warning',
      confirmLabel: 'Disable'
    });
    if (!ok) return;
    setError('');
    try {
      await api.patch(`/admin/threat-actors/${actor.id}/disable`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Disable failed'));
    }
  }

  async function enableActor(actor) {
    if (!actor?.id || !isAdmin) return;
    setError('');
    try {
      await api.patch(`/admin/threat-actors/${actor.id}/enable`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Enable failed'));
    }
  }

  if (!isAdmin) {
    return (
      <AppShell>
        <section style={ui.section}>
          <h1 style={ui.pageTitle}>Threat Actors</h1>
          <p style={ui.pageSub}>Admin access required.</p>
        </section>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <section style={ui.section} className={THREAT_ACTOR_PAGE_CLASS}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h1 style={ui.pageTitle}>Threat Actors</h1>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <label style={ui.checkLabel}>
              <input
                type="checkbox"
                checked={showInactive}
                onChange={(e) => {
                  setShowInactive(e.target.checked);
                  setPage(1);
                }}
              />
              Show inactive
            </label>
            <button type="button" style={ui.btnPrimary} onClick={openCreateModal}>Add Threat Actor</button>
          </div>
        </div>

        <div style={{ marginTop: 14, maxWidth: 420 }}>
          <input
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            style={ui.input}
            placeholder="Search threat actors..."
            aria-label="Search threat actors"
          />
        </div>

        {error ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{error}</div> : null}

        <div className="threat-actors-table-wrap">
          <table className={`ioc-table ${THREAT_ACTOR_TABLE_CLASS}`} style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th className="ta-col-name" style={ui.th}>Name</th>
                <th className="ta-col-aliases" style={ui.th}>Aliases</th>
                <th className="ta-col-description" style={ui.th}>Description</th>
                <th className="ta-col-iocs" style={ui.th} title="Unique IOCs: analyst associations plus current source-reported assertions (deduplicated)">IOCs</th>
                <th className="ta-col-active" style={ui.th}>Active</th>
                <th className="ta-col-created" style={ui.th}>Created At</th>
                <th className={THREAT_ACTOR_ACTIONS_COL_CLASS} style={ui.th}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading && !actors.length ? (
                <tr><td colSpan={7} style={ui.td}>Loading…</td></tr>
              ) : !actors.length ? (
                <tr><td colSpan={7} style={{ ...ui.td, padding: 0 }}>
                  <EmptyState
                    title={search ? 'No matching threat actors' : 'No threat actors yet'}
                    description={search ? 'Try a different search term.' : 'Add a threat actor to link them to IOCs.'}
                    ctaLabel="Add Threat Actor"
                    canWrite={isAdmin && !search}
                    onCta={openCreateModal}
                  />
                </td></tr>
              ) : actors.map((actor) => {
                const descriptionCell = formatThreatActorDescriptionCell(actor.description);
                const aliasesCell = formatThreatActorAliasesCell(actor.aliases);
                return (
                <tr key={actor.id} className="threat-actors-row" style={{ opacity: actor.active ? 1 : 0.62 }}>
                  <td className="ta-col-name" style={ui.td}>
                    <div style={{ fontWeight: 600 }}>
                      <Link to={threatActorDetailHref(actor.id)} style={{ color: '#e2e8f0', textDecoration: 'none' }}>{actor.name}</Link>
                    </div>
                    <div style={{ fontSize: 11, color: '#64748b' }}>{actor.slug || actor.name}</div>
                  </td>
                  <td className="ta-col-aliases" style={ui.td}>
                    <span
                      className={aliasesCell.isPlaceholder ? 'ta-aliases-static' : THREAT_ACTOR_ALIASES_CLAMP_CLASS}
                      title={aliasesCell.title}
                    >
                      {aliasesCell.displayText}
                    </span>
                  </td>
                  <td className="ta-col-description" style={ui.td}>
                    {descriptionCell.isPlaceholder ? (
                      <span className={`ta-description-static ${THREAT_ACTOR_DESCRIPTION_CLAMP_CLASS}`}>
                        {descriptionCell.displayText}
                      </span>
                    ) : descriptionCell.expandable ? (
                      <button
                        type="button"
                        className={`ta-description-button ${THREAT_ACTOR_DESCRIPTION_CLAMP_CLASS}`}
                        onClick={() => {
                          const modalState = buildThreatActorDescriptionModalState(actor);
                          if (modalState) setDescriptionModalActor(modalState);
                        }}
                        aria-label={`View full description for ${actor.name}`}
                      >
                        {descriptionCell.displayText}
                      </button>
                    ) : (
                      <span className={`ta-description-static ${THREAT_ACTOR_DESCRIPTION_CLAMP_CLASS}`}>
                        {descriptionCell.displayText}
                      </span>
                    )}
                  </td>
                  <td className="ta-col-iocs" style={ui.td}>
                    {Number(actor.associated_iocs?.all_unique) > 0 ? (
                      <Link
                        to={threatActorDetailHref(actor.id)}
                        title={`${actor.associated_iocs.direct_unique ?? 0} direct · ${actor.associated_iocs.context_unique ?? actor.associated_iocs.source_unique} context · ${actor.associated_iocs.analyst_unique} analyst (unique IOCs; scopes overlap)`}
                        style={{ color: '#93c5fd', fontWeight: 600, textDecoration: 'none' }}
                      >
                        {formatAssociatedIocCount(actor.associated_iocs)}
                      </Link>
                    ) : <span style={{ color: '#64748b' }}>0</span>}
                  </td>
                  <td className="ta-col-active" style={ui.td}>{actor.active ? 'Yes' : 'No'}</td>
                  <td className="ta-col-created" style={ui.td}>{formatUserDateTime(actor.created_at)}</td>
                  <td className={THREAT_ACTOR_ACTIONS_COL_CLASS} style={ui.td}>
                    <div className={THREAT_ACTOR_ACTION_BUTTONS_CLASS}>
                      <Link to={threatActorDetailHref(actor.id)} style={{ ...ui.btnCompact, textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}>View IOCs</Link>
                      <button type="button" style={ui.btnCompact} onClick={() => openEditModal(actor)}>Edit</button>
                      {actor.active ? (
                        <button type="button" style={ui.btnCompact} onClick={() => disableActor(actor).catch(() => {})}>Disable</button>
                      ) : (
                        <button type="button" style={ui.btnCompact} onClick={() => enableActor(actor).catch(() => {})}>Enable</button>
                      )}
                    </div>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {pagination.total_items > 0 ? (
          <div style={{
            marginTop: 14,
            display: 'flex',
            flexWrap: 'wrap',
            gap: 10,
            alignItems: 'center',
            justifyContent: 'space-between',
            color: '#94a3b8',
            fontSize: 13
          }}
          >
            <div>{showingLabel}{loading ? ' · Updating…' : ''}</div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <button
                type="button"
                style={ui.btnCompact}
                disabled={!pagination.has_previous || loading}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </button>
              <span>
                Page {pagination.page} of {pagination.total_pages}
              </span>
              <button
                type="button"
                style={ui.btnCompact}
                disabled={!pagination.has_next || loading}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        ) : null}
      </section>

      {showFormModal ? (
        <ModalOverlay
          size="sm"
          title={editingActor ? 'Edit Threat Actor' : 'Add Threat Actor'}
          onClose={saving ? undefined : () => setShowFormModal(false)}
          initialFocusRef={actorNameRef}
          footer={(
            <>
              <button
                type="button"
                className={buttonClassName({ variant: 'secondary' })}
                data-modal-cancel
                onClick={() => setShowFormModal(false)}
                disabled={saving}
              >
                Cancel
              </button>
              <button
                type="submit"
                form="threat-actor-form"
                className={buttonClassName({ variant: 'primary' })}
                disabled={saving}
              >
                {saving ? 'Saving…' : (editingActor ? 'Save Changes' : 'Create Threat Actor')}
              </button>
            </>
          )}
        >
          <form id="threat-actor-form" onSubmit={submitForm} noValidate>
            <FeedFormField ui={ui} label="Name" fullWidth required>
              <input ref={actorNameRef} required value={form.name} onChange={(e) => setForm((x) => ({ ...x, name: e.target.value }))} style={ui.input} placeholder="e.g. APT29" />
            </FeedFormField>
            <FeedFormField ui={ui} label="Aliases" helper="Comma-separated alternate names." fullWidth>
              <input value={form.aliases} onChange={(e) => setForm((x) => ({ ...x, aliases: e.target.value }))} style={ui.input} placeholder="Cozy Bear, The Dukes" />
            </FeedFormField>
            <FeedFormField ui={ui} label="Description" fullWidth>
              <textarea value={form.description} onChange={(e) => setForm((x) => ({ ...x, description: e.target.value }))} style={ui.textarea} placeholder="Optional description" />
            </FeedFormField>
            <FeedFormField ui={ui} label="Active" fullWidth>
              <label style={ui.checkLabel}>
                <input type="checkbox" checked={form.active} onChange={(e) => setForm((x) => ({ ...x, active: e.target.checked }))} />
                Threat actor is active
              </label>
            </FeedFormField>
            {formError ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{formError}</div> : null}
          </form>
        </ModalOverlay>
      ) : null}

      {descriptionModalActor ? (
        <ModalOverlay
          size="md"
          title={threatActorDescriptionModalTitle(descriptionModalActor.name)}
          onClose={() => setDescriptionModalActor(null)}
          footer={(
            <button
              type="button"
              className={buttonClassName({ variant: 'secondary' })}
              data-modal-cancel
              onClick={() => setDescriptionModalActor(null)}
            >
              Close
            </button>
          )}
        >
          <div style={{ whiteSpace: 'pre-wrap', lineHeight: 1.55, color: '#e2e8f0' }}>
            {descriptionModalActor.description}
          </div>
        </ModalOverlay>
      ) : null}
    </AppShell>
  );
}

/**
 * Source-reported labels matching the catalog search that are NOT catalog
 * families — so an unresolved OTX label never looks like "no related IOCs".
 */
function MalwareFamilySourceLabelMatches({ search }) {
  const [labels, setLabels] = useState([]);
  useEffect(() => {
    const q = String(search || '').trim();
    if (q.length < 2) {
      setLabels([]);
      return undefined;
    }
    const controller = new AbortController();
    api.get('/malware-family-source-labels', { params: { q, limit: 8 }, signal: controller.signal })
      .then(({ data }) => setLabels(Array.isArray(data?.source_labels) ? data.source_labels : []))
      .catch(() => {
        if (!controller.signal.aborted) setLabels([]);
      });
    return () => controller.abort();
  }, [search]);

  const unresolved = labels.filter((l) => l.resolution !== 'resolved');
  if (!unresolved.length) return null;
  return (
    <div className="mf-source-label-matches" style={{ marginTop: 12, padding: '10px 12px', border: '1px solid #334155', borderRadius: 10, background: '#0b1220' }}>
      <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 8 }}>
        Source-reported labels not in the catalog
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
        {unresolved.map((l) => (
          <Link
            key={l.label_key}
            to={malwareFamilySourceLabelHref(l.label)}
            title={`${l.current_assertions} current source assertions · ${l.resolution}`}
            style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '3px 10px', borderRadius: 999, fontSize: 12, fontWeight: 600, color: '#e2e8f0', background: '#1e293b', border: '1px solid #475569', textDecoration: 'none', maxWidth: '100%', overflowWrap: 'anywhere' }}
          >
            {l.label}
            <span style={{ color: '#94a3b8', fontWeight: 500 }}>{Number(l.ioc_rows || 0).toLocaleString('en-US')} IOCs</span>
          </Link>
        ))}
      </div>
    </div>
  );
}

const MF_DISCOVERY_PILL = {
  display: 'inline-flex',
  alignItems: 'center',
  padding: '2px 8px',
  borderRadius: 999,
  fontSize: 11,
  fontWeight: 700,
  whiteSpace: 'nowrap'
};

/** Catalog description with its cited https links clickable (plain text otherwise). */
function CatalogDescription({ text }) {
  const parts = String(text || '').split(/(https:\/\/[^\s<>"]+)/g);
  return (
    <div style={{ maxWidth: 860, color: '#cbd5e1', lineHeight: 1.5, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
      {parts.map((part, i) => (/^https:\/\//.test(part)
        ? <a key={i} href={part.replace(/[.,;)]+$/, '')} target="_blank" rel="noopener noreferrer" style={{ color: '#93c5fd' }}>{part}</a>
        : <React.Fragment key={i}>{part}</React.Fragment>))}
    </div>
  );
}

function MalwareFamilyStat({ label, value, hint }) {
  return (
    <div title={hint || undefined} style={{ padding: '10px 14px', border: '1px solid #334155', borderRadius: 10, background: '#0b1220', minWidth: 120 }}>
      <div style={{ fontSize: 11, color: '#94a3b8', textTransform: 'uppercase', letterSpacing: 0.4 }}>{label}</div>
      <div style={{ fontSize: 20, fontWeight: 700, color: '#e2e8f0', fontVariantNumeric: 'tabular-nums' }}>{Number(value || 0).toLocaleString('en-US')}</div>
    </div>
  );
}

/**
 * Malware Family → associated IOCs (mode "family"), or raw source-reported
 * label → IOCs (mode "label"). Server-side paging/filtering; never preloads.
 */
function MalwareFamilyIocsPage({ mode = 'family' }) {
  const ui = PUBLISHED_FEEDS_UI;
  const { familyId } = useParams();
  const [searchParams, setSearchParams] = useSearchParams();
  const label = mode === 'label' ? String(searchParams.get('label') || '').trim() : '';
  const [state, setState] = useState(() => parseDiscoveryUrlState(searchParams));
  const [searchInput, setSearchInput] = useState(state.q);
  const [family, setFamily] = useState(null);
  const [summary, setSummary] = useState(null);
  const [items, setItems] = useState([]);
  const [pagination, setPagination] = useState({ total: 0, has_more: false });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const seqRef = useRef(0);

  const update = useCallback((patch) => {
    setState((prev) => ({ ...prev, page: 1, ...patch }));
  }, []);

  useEffect(() => {
    const t = setTimeout(() => {
      const next = searchInput.trim();
      setState((prev) => (prev.q === next ? prev : { ...prev, q: next, page: 1 }));
    }, 300);
    return () => clearTimeout(t);
  }, [searchInput]);

  useEffect(() => {
    setSearchParams(buildDiscoveryUrlSearchParams(state, mode === 'label' ? { label } : {}), { replace: true });
  }, [state, label, mode]);

  // Family identity + counts (once per family / lifecycle).
  useEffect(() => {
    if (mode !== 'family' || !familyId) return undefined;
    const controller = new AbortController();
    api.get(`/malware-families/${encodeURIComponent(familyId)}`, { params: { lifecycle: state.lifecycle }, signal: controller.signal })
      .then(({ data }) => {
        setFamily(data?.malware_family || null);
        setSummary(data?.summary || null);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setFamily(null);
        setError(apiErrorMessage(err, 'Failed to load malware family'));
      });
    return () => controller.abort();
  }, [mode, familyId, state.lifecycle]);

  useEffect(() => {
    if (mode === 'label' && !label) {
      setLoading(false);
      return undefined;
    }
    const seq = ++seqRef.current;
    const controller = new AbortController();
    setLoading(true);
    setError('');
    const params = buildDiscoveryQueryParams(state);
    const request = mode === 'label'
      ? api.get('/malware-family-source-labels/iocs', { params: { ...params, label }, signal: controller.signal })
      : api.get(`/malware-families/${encodeURIComponent(familyId)}/iocs`, { params: { ...params, summary: 'false' }, signal: controller.signal });
    request
      .then(({ data }) => {
        if (seq !== seqRef.current) return;
        setItems(Array.isArray(data?.items) ? data.items : []);
        setPagination(data?.pagination || { total: 0, has_more: false });
        if (mode === 'label') setSummary(data?.summary || null);
      })
      .catch((err) => {
        if (controller.signal.aborted || seq !== seqRef.current) return;
        setItems([]);
        setPagination({ total: 0, has_more: false });
        setError(apiErrorMessage(err, 'Failed to load associated IOCs'));
      })
      .finally(() => {
        if (seq === seqRef.current) setLoading(false);
      });
    return () => controller.abort();
  }, [mode, familyId, label, state]);

  const title = mode === 'label' ? (label || 'Source label') : (family?.name || 'Malware Family');
  const reference = family?.references?.[0] || null;
  const total = Number(pagination?.total || 0);
  const pageSize = MALWARE_FAMILY_DISCOVERY_PAGE_SIZE;
  const from = total ? (state.page - 1) * pageSize + 1 : 0;
  const to = Math.min(state.page * pageSize, total);
  const byType = summary?.by_type ? Object.entries(summary.by_type) : [];
  const filtersActive = state.scope !== 'all' || state.type || state.status !== 'all' || state.q;

  return (
    <AppShell>
      <section style={ui.section} className="mf-discovery-page">
        <div style={{ fontSize: 13, marginBottom: 8 }}>
          <Link to="/administration/malware-families" style={{ color: '#93c5fd', textDecoration: 'none' }}>← Malware Families</Link>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', gap: 10 }}>
          <h1 style={{ ...ui.pageTitle, overflowWrap: 'anywhere' }}>{title}</h1>
          {mode === 'label' ? (
            <span style={{ ...MF_DISCOVERY_PILL, color: '#fcd34d', background: 'rgba(120,53,15,0.25)', border: '1px solid #854d0e' }}>
              Source-reported label · not a catalog family
            </span>
          ) : null}
          {family && family.active === false ? (
            <span style={{ ...MF_DISCOVERY_PILL, color: '#94a3b8', background: '#1e293b', border: '1px solid #475569' }}>Inactive</span>
          ) : null}
        </div>
        {mode === 'family' && family ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginTop: 6, fontSize: 13, color: '#94a3b8' }}>
            {reference ? (
              <div>
                {reference.url
                  ? <a href={reference.url} target="_blank" rel="noopener noreferrer" style={{ color: '#94a3b8' }}>{`${reference.source_name} · ${reference.external_id}`}</a>
                  : `${reference.source_name} · ${reference.external_id}`}
              </div>
            ) : null}
            {family.aliases?.length ? <div style={{ overflowWrap: 'anywhere' }}>Aliases: {family.aliases.join(', ')}</div> : null}
            {family.description ? <CatalogDescription text={family.description} /> : null}
          </div>
        ) : null}
        {mode === 'label' ? (
          <div style={{ marginTop: 6, fontSize: 13, color: '#94a3b8', maxWidth: 760 }}>
            IOCs whose source intelligence reports this malware family label. It does not match a catalog family, so these are source-reported only.
          </div>
        ) : null}

        {summary ? (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, marginTop: 16 }}>
            <MalwareFamilyStat label="Unique IOCs" value={summary.all_unique} hint="Direct, Context and Analyst relationships, deduplicated by IOC (an IOC in several scopes counts once)" />
            <MalwareFamilyStat label="OTX Pulses" value={summary.otx_pulses} hint="Distinct AlienVault OTX Pulses supporting the source-reported associations" />
            {byType.length ? (
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 6, padding: '10px 14px', border: '1px solid #334155', borderRadius: 10, background: '#0b1220' }}>
                {byType.map(([t, n]) => (
                  <span key={t} style={{ ...MF_DISCOVERY_PILL, color: '#cbd5e1', background: '#1e293b', border: '1px solid #334155' }}>{t} {Number(n).toLocaleString('en-US')}</span>
                ))}
              </div>
            ) : null}
          </div>
        ) : null}

        <div className="mf-discovery-toolbar" style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center', marginTop: 16 }}>
          {mode === 'family' ? (
            <RelationshipScopeFilter value={state.scope} summary={summary} onChange={(scope) => update({ scope })} buttonStyle={ui.btnCompact} />
          ) : null}
          <select aria-label="IOC type" value={state.type} onChange={(e) => update({ type: e.target.value })} style={{ ...ui.input, width: 'auto' }}>
            {DISCOVERY_TYPE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
          <select aria-label="IOC status" value={state.status} onChange={(e) => update({ status: e.target.value })} style={{ ...ui.input, width: 'auto' }}>
            {DISCOVERY_STATUS_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
          <label style={ui.checkLabel} title="Withdrawn or stale source assertions only (never mixed into current results)">
            <input
              type="checkbox"
              checked={state.lifecycle === 'historical'}
              onChange={(e) => update({ lifecycle: e.target.checked ? 'historical' : 'current', scope: e.target.checked && state.scope === 'analyst' ? 'all' : state.scope })}
            />
            Historical evidence
          </label>
          <input
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Filter IOC value…"
            aria-label="Filter IOC value"
            style={{ ...ui.input, flex: '1 1 200px', maxWidth: 320 }}
          />
        </div>

        {error ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{error}</div> : null}

        <div className="mf-discovery-table-wrap" style={{ marginTop: 12, overflowX: 'auto' }}>
          <table className="ioc-table mf-discovery-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th style={ui.th}>IOC</th>
                <th style={ui.th}>Type</th>
                <th style={ui.th}>Status</th>
                <th className="mf-discovery-col-secondary" style={ui.th}>Confidence</th>
                <th className="mf-discovery-col-secondary" style={ui.th}>Source</th>
                <th style={ui.th}>Relationship</th>
                <th className="mf-discovery-col-secondary" style={ui.th}>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {loading && !items.length ? (
                <tr><td colSpan={7} style={ui.td}>Loading…</td></tr>
              ) : !items.length ? (
                <tr><td colSpan={7} style={{ ...ui.td, padding: 0 }}>
                  <EmptyState
                    title={filtersActive ? 'No matching IOCs' : 'No associated IOCs'}
                    description={filtersActive
                      ? 'Try different filters.'
                      : (mode === 'family'
                        ? 'No analyst attribution or current source assertion links an IOC to this family.'
                        : 'No source assertion uses this label.')}
                  />
                </td></tr>
              ) : items.map((item) => {
                const row = item.ioc || {};
                const status = String(row.lifecycle_status || item.status || 'active').toLowerCase();
                const confidence = row.confidence_effective || item.confidence || null;
                const sourceLabel = row.display_source || (item.source_names && item.source_names[0]) || '—';
                const sourceExtra = Number(row.display_source_extra || 0);
                const ev = formatDiscoveryEvidence(item, mode === 'family' ? family?.name : null);
                const firstEvidence = item.evidence?.[0] || null;
                return (
                  <tr key={`${item.type}|${item.value}`}>
                    <td style={{ ...ui.td, whiteSpace: 'normal', overflowWrap: 'anywhere', wordBreak: 'break-word', lineHeight: 1.35 }}>
                      <IocLink publicId={item.public_id}>{item.value}</IocLink>
                    </td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>{item.type}</td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>{iocStatusBadge(status)}</td>
                    <td className="mf-discovery-col-secondary" style={ui.td}>
                      {confidence ? <span style={confidenceBadgeStyle(confidence)}>{confidence}</span> : '—'}
                    </td>
                    <td className="mf-discovery-col-secondary" style={{ ...ui.td, overflowWrap: 'anywhere' }}>
                      {sourceLabel}{sourceExtra > 0 ? <span style={{ color: '#94a3b8' }}> +{sourceExtra}</span> : null}
                    </td>
                    <td style={ui.td}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-start' }}>
                        <RelationshipScopePills scopes={item.relationship_scopes} associationKinds={item.association_kinds} />
                      </div>
                    </td>
                    <td className="mf-discovery-col-secondary" style={{ ...ui.td, fontSize: 12, color: '#94a3b8', overflowWrap: 'anywhere', lineHeight: 1.4 }}>
                      {ev.reportedAs.length ? <div>Reported as: <span style={{ color: '#e2e8f0' }}>{ev.reportedAs.join(', ')}</span></div> : null}
                      {ev.referenceLabel ? <div>{ev.referenceLabel}</div> : null}
                      {firstEvidence?.evidence_title ? (
                        <div>
                          {firstEvidence.evidence_url
                            ? <a href={firstEvidence.evidence_url} target="_blank" rel="noopener noreferrer" style={{ color: '#93c5fd' }}>{firstEvidence.evidence_title}</a>
                            : firstEvidence.evidence_title}
                        </div>
                      ) : null}
                      {!ev.reportedAs.length && !ev.referenceLabel && !firstEvidence ? '—' : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {total > 0 ? (
          <div style={{ marginTop: 14, display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center', justifyContent: 'space-between', color: '#94a3b8', fontSize: 13 }}>
            <div>{`Showing ${from}–${to} of ${total.toLocaleString('en-US')} unique IOCs`}{loading ? ' · Updating…' : ''}</div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button type="button" style={ui.btnCompact} disabled={state.page <= 1 || loading} onClick={() => setState((p) => ({ ...p, page: Math.max(1, p.page - 1) }))}>Previous</button>
              <button type="button" style={ui.btnCompact} disabled={!pagination?.has_more || loading} onClick={() => setState((p) => ({ ...p, page: p.page + 1 }))}>Next</button>
            </div>
          </div>
        ) : null}
      </section>
    </AppShell>
  );
}

function MalwareFamilyManagerPage() {
  const { isAdmin } = useSession();
  const requestConfirm = useAppConfirm();
  const [searchParams, setSearchParams] = useSearchParams();
  const ui = PUBLISHED_FEEDS_UI;
  const initial = useMemo(() => parseMalwareFamilyManagerUrlState(searchParams), []);
  const [families, setFamilies] = useState([]);
  const [pagination, setPagination] = useState({
    page: initial.page,
    page_size: MALWARE_FAMILY_MANAGER_PAGE_SIZE,
    total_items: 0,
    total_pages: 1,
    has_previous: false,
    has_next: false
  });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [showInactive, setShowInactive] = useState(initial.showInactive);
  const [page, setPage] = useState(initial.page);
  const [searchInput, setSearchInput] = useState(initial.search);
  const [search, setSearch] = useState(initial.search.trim());
  const [showFormModal, setShowFormModal] = useState(false);
  const [editingFamily, setEditingFamily] = useState(null);
  const [form, setForm] = useState(EMPTY_MALWARE_FAMILY_FORM);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState('');
  const [descriptionModalFamily, setDescriptionModalFamily] = useState(null);
  const requestSeqRef = useRef(0);
  const abortRef = useRef(null);
  const familyNameRef = useRef(null);

  // Catalog is readable by every role (discovery entry point); writes stay admin-only.
  const load = useCallback(async () => {
    const seq = ++requestSeqRef.current;
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError('');
    try {
      const params = buildMalwareFamilyManagerQueryParams({ page, search, showInactive });
      const { data } = await api.get('/admin/malware-families', { params, signal: controller.signal });
      if (seq !== requestSeqRef.current) return;
      const items = Array.isArray(data?.malware_families) ? data.malware_families : [];
      const pag = data?.pagination || {
        page,
        page_size: MALWARE_FAMILY_MANAGER_PAGE_SIZE,
        total_items: items.length,
        total_pages: 1,
        has_previous: false,
        has_next: false
      };
      setFamilies(items);
      setPagination(pag);
      const clamped = clampMalwareFamilyManagerPage(page, pag.total_items, MALWARE_FAMILY_MANAGER_PAGE_SIZE);
      if (clamped !== page) setPage(clamped);
    } catch (err) {
      if (err?.code === 'ERR_CANCELED' || err?.name === 'CanceledError' || err?.name === 'AbortError') return;
      if (seq !== requestSeqRef.current) return;
      setFamilies([]);
      setPagination({
        page: 1,
        page_size: MALWARE_FAMILY_MANAGER_PAGE_SIZE,
        total_items: 0,
        total_pages: 1,
        has_previous: false,
        has_next: false
      });
      setError(apiErrorMessage(err, 'Failed to load malware families'));
    } finally {
      if (seq === requestSeqRef.current) setLoading(false);
    }
  }, [page, search, showInactive]);

  useEffect(() => {
    load().catch(() => {});
    return () => {
      if (abortRef.current) abortRef.current.abort();
    };
  }, [load]);

  useEffect(() => {
    const t = setTimeout(() => {
      const next = searchInput.trim();
      setSearch((prev) => {
        if (prev === next) return prev;
        setPage(1);
        return next;
      });
    }, MALWARE_FAMILY_MANAGER_SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(t);
  }, [searchInput]);

  useEffect(() => {
    setSearchParams(buildMalwareFamilyManagerUrlSearchParams({ page, search, showInactive }), { replace: true });
  }, [page, search, showInactive, setSearchParams]);

  const showingLabel = formatMalwareFamilyManagerShowingLabel({
    page: pagination.page,
    pageSize: pagination.page_size || MALWARE_FAMILY_MANAGER_PAGE_SIZE,
    totalItems: pagination.total_items
  });

  function openCreateModal() {
    setEditingFamily(null);
    setForm(EMPTY_MALWARE_FAMILY_FORM);
    setFormError('');
    setShowFormModal(true);
  }

  function openEditModal(family) {
    setEditingFamily(family);
    setForm({
      name: family?.name || '',
      aliases: formatMalwareFamilyAliases(family?.aliases) === '—' ? '' : formatMalwareFamilyAliases(family?.aliases),
      description: family?.description || '',
      active: family?.active !== false
    });
    setFormError('');
    setShowFormModal(true);
  }

  async function submitForm(e) {
    e.preventDefault();
    if (!isAdmin) return;
    setSaving(true);
    setFormError('');
    try {
      const payload = {
        name: form.name.trim(),
        aliases: form.aliases,
        description: form.description,
        active: form.active
      };
      if (editingFamily?.id) {
        await api.patch(`/admin/malware-families/${editingFamily.id}`, payload);
      } else {
        await api.post('/admin/malware-families', payload);
      }
      setShowFormModal(false);
      setEditingFamily(null);
      setForm(EMPTY_MALWARE_FAMILY_FORM);
      await load();
    } catch (err) {
      setFormError(apiErrorMessage(err, editingFamily ? 'Update failed' : 'Create failed'));
    } finally {
      setSaving(false);
    }
  }

  async function disableFamily(family) {
    if (!family?.id || !isAdmin) return;
    const ok = await requestConfirm({
      title: 'Disable malware family?',
      description: `Disable malware family "${family.name}"? Existing IOC assignments will remain visible, but the family will no longer appear in pickers.`,
      variant: 'warning',
      confirmLabel: 'Disable'
    });
    if (!ok) return;
    setError('');
    try {
      await api.patch(`/admin/malware-families/${family.id}/disable`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Disable failed'));
    }
  }

  async function enableFamily(family) {
    if (!family?.id || !isAdmin) return;
    setError('');
    try {
      await api.patch(`/admin/malware-families/${family.id}/enable`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Enable failed'));
    }
  }

  return (
    <AppShell>
      <section style={ui.section} className={MALWARE_FAMILY_PAGE_CLASS}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h1 style={ui.pageTitle}>Malware Families</h1>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <label style={ui.checkLabel}>
              <input
                type="checkbox"
                checked={showInactive}
                onChange={(e) => {
                  setShowInactive(e.target.checked);
                  setPage(1);
                }}
              />
              Show inactive
            </label>
            {isAdmin ? <button type="button" style={ui.btnPrimary} onClick={openCreateModal}>Add Malware Family</button> : null}
          </div>
        </div>

        <div style={{ marginTop: 14, maxWidth: 420 }}>
          <input
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            style={ui.input}
            placeholder="Search malware families..."
            aria-label="Search malware families"
          />
        </div>
        <MalwareFamilySourceLabelMatches search={search} />

        {error ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{error}</div> : null}

        <div className="malware-families-table-wrap">
          <table className={`ioc-table ${MALWARE_FAMILY_TABLE_CLASS}`} style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th className="mf-col-name" style={ui.th}>Name</th>
                <th className="mf-col-aliases" style={ui.th}>Aliases</th>
                <th className="mf-col-description" style={ui.th}>Description</th>
                <th className="mf-col-iocs" style={ui.th} title="Unique IOCs: analyst associations plus current source-reported assertions (deduplicated)">IOCs</th>
                <th className="mf-col-active" style={ui.th}>Active</th>
                <th className="mf-col-created" style={ui.th}>Created At</th>
                <th className={MALWARE_FAMILY_ACTIONS_COL_CLASS} style={ui.th}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading && !families.length ? (
                <tr><td colSpan={7} style={ui.td}>Loading…</td></tr>
              ) : !families.length ? (
                <tr><td colSpan={7} style={{ ...ui.td, padding: 0 }}>
                  <EmptyState
                    title={search ? 'No matching malware families' : 'No malware families yet'}
                    description={search ? 'Try a different search term.' : 'Add a malware family to link them to IOCs.'}
                    ctaLabel="Add Malware Family"
                    canWrite={isAdmin && !search}
                    onCta={openCreateModal}
                  />
                </td></tr>
              ) : families.map((family) => {
                const descriptionCell = formatMalwareFamilyDescriptionCell(family.description);
                const aliasesCell = formatMalwareFamilyAliasesCell(family.aliases);
                const referenceLine = formatMalwareFamilyReferenceLine(family);
                return (
                <tr key={family.id} className="malware-families-row" style={{ opacity: family.active ? 1 : 0.62 }}>
                  <td className="mf-col-name" style={ui.td}>
                    <div style={{ fontWeight: 600 }}>
                      <Link to={malwareFamilyDetailHref(family.id)} style={{ color: '#e2e8f0', textDecoration: 'none' }}>{family.name}</Link>
                    </div>
                    {referenceLine ? (
                      <div className="mf-reference" style={{ fontSize: 11, color: '#64748b' }} title={referenceLine.title || undefined}>
                        {referenceLine.url ? (
                          <a href={referenceLine.url} target="_blank" rel="noopener noreferrer" style={{ color: '#64748b' }}>{referenceLine.label}</a>
                        ) : referenceLine.label}
                      </div>
                    ) : (
                      <div style={{ fontSize: 11, color: '#64748b' }}>{family.slug || family.name}</div>
                    )}
                  </td>
                  <td className="mf-col-aliases" style={ui.td}>
                    <span
                      className={aliasesCell.isPlaceholder ? 'mf-aliases-static' : MALWARE_FAMILY_ALIASES_CLAMP_CLASS}
                      title={aliasesCell.title}
                    >
                      {aliasesCell.displayText}
                    </span>
                  </td>
                  <td className="mf-col-description" style={ui.td}>
                    {descriptionCell.isPlaceholder ? (
                      <span className={`mf-description-static ${MALWARE_FAMILY_DESCRIPTION_CLAMP_CLASS}`}>
                        {descriptionCell.displayText}
                      </span>
                    ) : descriptionCell.expandable ? (
                      <button
                        type="button"
                        className={`mf-description-button ${MALWARE_FAMILY_DESCRIPTION_CLAMP_CLASS}`}
                        onClick={() => {
                          const modalState = buildMalwareFamilyDescriptionModalState(family);
                          if (modalState) setDescriptionModalFamily(modalState);
                        }}
                        aria-label={`View full description for ${family.name}`}
                      >
                        {descriptionCell.displayText}
                      </button>
                    ) : (
                      <span className={`mf-description-static ${MALWARE_FAMILY_DESCRIPTION_CLAMP_CLASS}`}>
                        {descriptionCell.displayText}
                      </span>
                    )}
                  </td>
                  <td className="mf-col-iocs" style={ui.td}>
                    {Number(family.associated_iocs?.all_unique) > 0 ? (
                      <Link
                        to={malwareFamilyDetailHref(family.id)}
                        title={`${family.associated_iocs.direct_unique ?? 0} direct · ${family.associated_iocs.context_unique ?? family.associated_iocs.source_unique} context · ${family.associated_iocs.analyst_unique} analyst (unique IOCs; scopes overlap)`}
                        style={{ color: '#93c5fd', fontWeight: 600, textDecoration: 'none' }}
                      >
                        {formatAssociatedIocCount(family.associated_iocs)}
                      </Link>
                    ) : <span style={{ color: '#64748b' }}>0</span>}
                  </td>
                  <td className="mf-col-active" style={ui.td}>{family.active ? 'Yes' : 'No'}</td>
                  <td className="mf-col-created" style={ui.td}>{formatUserDateTime(family.created_at)}</td>
                  <td className={MALWARE_FAMILY_ACTIONS_COL_CLASS} style={ui.td}>
                    <div className={MALWARE_FAMILY_ACTION_BUTTONS_CLASS}>
                      <Link to={malwareFamilyDetailHref(family.id)} style={{ ...ui.btnCompact, textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}>View IOCs</Link>
                      {isAdmin ? (
                        <>
                          <button type="button" style={ui.btnCompact} onClick={() => openEditModal(family)}>Edit</button>
                          {family.active ? (
                            <button type="button" style={ui.btnCompact} onClick={() => disableFamily(family).catch(() => {})}>Disable</button>
                          ) : (
                            <button type="button" style={ui.btnCompact} onClick={() => enableFamily(family).catch(() => {})}>Enable</button>
                          )}
                        </>
                      ) : null}
                    </div>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {pagination.total_items > 0 ? (
          <div style={{
            marginTop: 14,
            display: 'flex',
            flexWrap: 'wrap',
            gap: 10,
            alignItems: 'center',
            justifyContent: 'space-between',
            color: '#94a3b8',
            fontSize: 13
          }}
          >
            <div>{showingLabel}{loading ? ' · Updating…' : ''}</div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <button
                type="button"
                style={ui.btnCompact}
                disabled={!pagination.has_previous || loading}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </button>
              <span>
                Page {pagination.page} of {pagination.total_pages}
              </span>
              <button
                type="button"
                style={ui.btnCompact}
                disabled={!pagination.has_next || loading}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        ) : null}
      </section>

      {showFormModal ? (
        <ModalOverlay
          size="sm"
          title={editingFamily ? 'Edit Malware Family' : 'Add Malware Family'}
          onClose={saving ? undefined : () => setShowFormModal(false)}
          initialFocusRef={familyNameRef}
          footer={(
            <>
              <button
                type="button"
                className={buttonClassName({ variant: 'secondary' })}
                data-modal-cancel
                onClick={() => setShowFormModal(false)}
                disabled={saving}
              >
                Cancel
              </button>
              <button
                type="submit"
                form="malware-family-form"
                className={buttonClassName({ variant: 'primary' })}
                disabled={saving}
              >
                {saving ? 'Saving…' : (editingFamily ? 'Save Changes' : 'Create Malware Family')}
              </button>
            </>
          )}
        >
          <form id="malware-family-form" onSubmit={submitForm} noValidate>
            <FeedFormField ui={ui} label="Name" fullWidth required>
              <input ref={familyNameRef} required value={form.name} onChange={(e) => setForm((x) => ({ ...x, name: e.target.value }))} style={ui.input} placeholder="e.g. Remcos" />
            </FeedFormField>
            <FeedFormField ui={ui} label="Aliases" helper="Comma-separated alternate names." fullWidth>
              <input value={form.aliases} onChange={(e) => setForm((x) => ({ ...x, aliases: e.target.value }))} style={ui.input} placeholder="Remcos RAT, REMCOS" />
            </FeedFormField>
            <FeedFormField ui={ui} label="Description" fullWidth>
              <textarea value={form.description} onChange={(e) => setForm((x) => ({ ...x, description: e.target.value }))} style={ui.textarea} placeholder="Optional description" />
            </FeedFormField>
            <FeedFormField ui={ui} label="Active" fullWidth>
              <label style={ui.checkLabel}>
                <input type="checkbox" checked={form.active} onChange={(e) => setForm((x) => ({ ...x, active: e.target.checked }))} />
                Malware family is active
              </label>
            </FeedFormField>
            {formError ? <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{formError}</div> : null}
          </form>
        </ModalOverlay>
      ) : null}

      {descriptionModalFamily ? (
        <ModalOverlay
          size="md"
          title={malwareFamilyDescriptionModalTitle(descriptionModalFamily.name)}
          onClose={() => setDescriptionModalFamily(null)}
          footer={(
            <button
              type="button"
              className={buttonClassName({ variant: 'secondary' })}
              data-modal-cancel
              onClick={() => setDescriptionModalFamily(null)}
            >
              Close
            </button>
          )}
        >
          <div style={{ whiteSpace: 'pre-wrap', lineHeight: 1.55, color: '#e2e8f0' }}>
            {descriptionModalFamily.description}
          </div>
        </ModalOverlay>
      ) : null}
    </AppShell>
  );
}

function formatIocSourceStateLabel(source) {
  const state = source?.state || (source?.archived_at ? 'archived' : source?.active === false ? 'disabled' : 'active');
  if (state === 'archived') return 'Archived';
  if (state === 'disabled') return 'Disabled';
  return 'Active';
}

function sourceIocCount(source) {
  return Number(source?.ioc_count ?? source?.usage_count ?? 0);
}

function IocSourcesPage() {
  const { isAdmin } = useSession();
  const ui = PUBLISHED_FEEDS_UI;
  const { options: threatClassOptions } = useThreatClassifications();
  const [sources, setSources] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [showInactive, setShowInactive] = useState(true);
  const [showFormModal, setShowFormModal] = useState(false);
  const [disableTarget, setDisableTarget] = useState(null);
  const [disableBusy, setDisableBusy] = useState(false);
  const [archiveTarget, setArchiveTarget] = useState(null);
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deletePreviewBusy, setDeletePreviewBusy] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [pageSuccess, setPageSuccess] = useState('');
  const [moveTarget, setMoveTarget] = useState(null);
  const [moveForm, setMoveForm] = useState({
    target_source_id: '',
    apply_target_defaults: true,
    archive_source_after_move: false
  });
  const [movePreview, setMovePreview] = useState(null);
  const [moveBusy, setMoveBusy] = useState(false);
  const [movePreviewBusy, setMovePreviewBusy] = useState(false);
  const [moveError, setMoveError] = useState('');
  const [moveSuccess, setMoveSuccess] = useState(null);
  const [editing, setEditing] = useState(null);
  const [form, setForm] = useState(EMPTY_IOC_SOURCE_FORM);
  const [typeOverridesDraft, setTypeOverridesDraft] = useState(defaultTypeOverridesDraft([]));
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState('');

  const load = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setError('');
    try {
      const params = showInactive ? { include_inactive: true } : {};
      const { data } = await api.get('/ioc-sources', { params });
      setSources(Array.isArray(data?.sources) ? data.sources : []);
    } catch (err) {
      setSources([]);
      setError(apiErrorMessage(err, 'Failed to load IOC sources'));
    } finally {
      setLoading(false);
    }
  }, [isAdmin, showInactive]);

  useEffect(() => { load().catch(() => {}); }, [load]);

  function closeFormModal() {
    setShowFormModal(false);
    setEditing(null);
    setFormError('');
    setTypeOverridesDraft(defaultTypeOverridesDraft([]));
  }

  function openCreateModal() {
    setEditing(null);
    setForm(EMPTY_IOC_SOURCE_FORM);
    setTypeOverridesDraft(defaultTypeOverridesDraft([]));
    setFormError('');
    setShowFormModal(true);
  }

  function openEditModal(source) {
    setEditing(source);
    setForm({
      name: source?.name || '',
      description: source?.description || '',
	      default_confidence: source?.default_confidence || '',
	      default_threat_classification: source?.default_threat_classification || '',
	      default_expire_policy: source?.default_expire_policy || 'never',
      default_expire_days: source?.default_expire_days ?? '',
      color: source?.color || '',
      active: source?.active !== false
    });
    setTypeOverridesDraft(defaultTypeOverridesDraft(source?.expiration_type_policies || []));
    setFormError('');
    setShowFormModal(true);
  }

  function normalizeNameInput(value) {
    return String(value || '').trim().replace(/\s+/g, '_').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64);
  }

  function formatDefaultExpire(source) {
    if (source?.default_expire_policy === 'expire_after_days') {
      return `${source.default_expire_days || '?'} days`;
    }
    if (source?.default_expire_policy === 'custom_date') return 'Custom date';
    return 'Never';
  }

  async function submitForm(e) {
    e.preventDefault();
    if (!isAdmin) return;
    if (!isSavableColor(form.color)) {
      setFormError('Badge color must be a hex value like #7c3aed, or left blank.');
      return;
    }
    setSaving(true);
    setFormError('');
    try {
      const payload = {
        description: form.description.trim() || null,
	        default_confidence: form.default_confidence || null,
	        default_threat_classification: form.default_threat_classification || null,
	        default_expire_policy: form.default_expire_policy || null,
        default_expire_days: form.default_expire_policy === 'expire_after_days'
          ? Number(form.default_expire_days) || null
          : null,
        color: form.color.trim() || null,
        active: form.active,
        expiration_type_policies: buildExpirationTypePoliciesPayload(typeOverridesDraft)
      };
      if (editing?.id) {
        await api.patch(`/ioc-sources/${editing.id}`, payload);
      } else {
        const normalizedName = normalizeNameInput(form.name);
        if (normalizedName.length < 3) {
          setFormError('Name must be 3–64 characters: letters, numbers, underscore, hyphen.');
          return;
        }
        await api.post('/ioc-sources', { ...payload, name: normalizedName });
      }
      invalidateSourceColorCatalog();
      closeFormModal();
      setForm(EMPTY_IOC_SOURCE_FORM);
      await load();
    } catch (err) {
      setFormError(apiErrorMessage(err, editing ? 'Update failed' : 'Create failed'));
    } finally {
      setSaving(false);
    }
  }

  async function enableSource(source) {
    if (!source?.id || !isAdmin) return;
    setError('');
    try {
      await api.post(`/admin/ioc-sources/${source.id}/enable`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Enable failed'));
    }
  }

  async function confirmDisableSource() {
    if (!disableTarget?.id || !isAdmin) return;
    setDisableBusy(true);
    setError('');
    try {
      await api.post(`/admin/ioc-sources/${disableTarget.id}/disable`);
      setDisableTarget(null);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Disable failed'));
    } finally {
      setDisableBusy(false);
    }
  }

  async function confirmArchiveSource() {
    if (!archiveTarget?.id || !isAdmin) return;
    setArchiveBusy(true);
    setError('');
    try {
      await api.post(`/admin/ioc-sources/${archiveTarget.id}/archive`);
      setArchiveTarget(null);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, 'Archive failed'));
    } finally {
      setArchiveBusy(false);
    }
  }

  async function confirmDeleteSource() {
    if (!deleteTarget?.id || !isAdmin) return;
    if (deleteTarget.deleteMode === 'blocked' || deleteTarget.deleteMode === 'published_feeds') return;
    setDeleteBusy(true);
    setDeleteError('');
    try {
      await api.delete(`/admin/ioc-sources/${deleteTarget.id}`);
      const deletedName = deleteTarget.name;
      setDeleteTarget(null);
      setPageSuccess(`Source "${deletedName}" deleted.`);
      await load();
    } catch (err) {
      const parsed = parseIocSourceDeleteError(err);
      setDeleteTarget((prev) => (prev ? {
        ...prev,
        deleteMode: parsed.mode || prev.deleteMode,
        deletePreview: {
          ...(prev.deletePreview || {}),
          published_feed_dependencies: parsed.published_feed_dependencies || prev.deletePreview?.published_feed_dependencies || []
        }
      } : prev));
      setDeleteError(parsed.message);
    } finally {
      setDeleteBusy(false);
    }
  }

  async function handleDeleteClick(source) {
    if (!source?.id || !isAdmin) return;
    setDeleteError('');
    setPageSuccess('');
    setDeletePreviewBusy(true);
    setDeleteTarget({ ...source, deleteMode: 'loading' });
    try {
      const { data } = await api.get(`/admin/ioc-sources/${source.id}/delete-preview`);
      setDeleteTarget({
        ...source,
        deleteMode: resolveDeleteModalMode(data),
        deletePreview: data
      });
    } catch (err) {
      setDeleteTarget({ ...source, deleteMode: 'empty', deletePreview: null });
      setDeleteError(apiErrorMessage(err, 'Failed to load delete preview'));
    } finally {
      setDeletePreviewBusy(false);
    }
  }

  function closeDeleteModal() {
    if (deleteBusy || deletePreviewBusy) return;
    setDeleteTarget(null);
    setDeleteError('');
  }

  function openMoveModal(source) {
    setMoveTarget(source);
    setMoveForm({
      target_source_id: '',
      apply_target_defaults: true,
      archive_source_after_move: false
    });
    setMovePreview(null);
    setMoveError('');
    setMoveSuccess(null);
  }

  function closeMoveModal() {
    if (moveBusy || movePreviewBusy) return;
    setMoveTarget(null);
    setMovePreview(null);
    setMoveError('');
    setMoveSuccess(null);
  }

  const moveTargetOptions = useMemo(
    () => sources.filter((s) => {
      if (!moveTarget?.id) return false;
      if (String(s.id) === String(moveTarget.id)) return false;
      const state = s.state || (s.archived_at ? 'archived' : s.active === false ? 'disabled' : 'active');
      return state === 'active';
    }),
    [sources, moveTarget]
  );

  async function runMovePreview() {
    if (!moveTarget?.id || !moveForm.target_source_id) {
      setMoveError('Select a target source.');
      return;
    }
    setMovePreviewBusy(true);
    setMoveError('');
    setMoveSuccess(null);
    try {
      const { data } = await api.post(`/admin/ioc-sources/${moveTarget.id}/move-preview`, moveForm);
      setMovePreview(data);
    } catch (err) {
      setMovePreview(null);
      setMoveError(apiErrorMessage(err, 'Preview failed'));
    } finally {
      setMovePreviewBusy(false);
    }
  }

  async function confirmMoveSource() {
    if (!moveTarget?.id || !moveForm.target_source_id || !isAdmin) return;
    setMoveBusy(true);
    setMoveError('');
    try {
      const { data } = await api.post(`/admin/ioc-sources/${moveTarget.id}/move`, moveForm);
      setMoveSuccess(data);
      setMovePreview(null);
      await load();
    } catch (err) {
      setMoveError(apiErrorMessage(err, 'Move failed'));
    } finally {
      setMoveBusy(false);
    }
  }

  if (!isAdmin) {
    return (
      <AppShell>
        <section style={ui.section}>
          <h1 style={ui.pageTitle}>IOC Sources</h1>
          <p style={ui.pageSub}>Admin access required.</p>
        </section>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <section style={ui.section}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, flexWrap: 'wrap', marginBottom: 16 }}>
          <div style={{ minWidth: 0, flex: '1 1 280px' }}>
            <h1 style={ui.pageTitle}>IOC Sources</h1>
            <p style={ui.pageSub}>Provenance labels for manual IOC entries. Archive or disable sources to hide them from Add IOC while preserving existing evidence.</p>
          </div>
          <button type="button" style={{ ...ui.btnPrimary, flexShrink: 0 }} onClick={openCreateModal}>Add Source</button>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', marginBottom: 14 }}>
          <label style={{ ...ui.checkLabel, display: 'inline-flex', margin: 0 }}>
            <input type="checkbox" checked={showInactive} onChange={(e) => setShowInactive(e.target.checked)} />
            Show inactive and archived sources
          </label>
        </div>

        {pageSuccess ? <div style={{ ...ui.banner, marginBottom: 12, borderColor: '#166534', color: '#86efac' }}>{pageSuccess}</div> : null}
        {error ? <div style={{ ...ui.banner, marginBottom: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{error}</div> : null}

        <div style={{ overflowX: 'auto' }}>
          <table className="ioc-table" style={{ width: '100%', minWidth: 640, borderCollapse: 'collapse', fontSize: 13 }}>
            <thead>
              <tr style={ui.thead}>
                <th style={ui.th}>Name</th>
	                  <th style={ui.th}>Default Confidence</th>
	                  <th style={ui.th}>Default Threat Class</th>
	                  <th style={ui.th}>Default Expire</th>
                <th style={ui.th}>IOCs</th>
                <th style={ui.th}>State</th>
                <th style={{ ...ui.th, textAlign: 'right', whiteSpace: 'nowrap' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
	                <tr><td colSpan={7} style={ui.td}>Loading…</td></tr>
              ) : sources.length ? sources.map((s) => {
                const iocCount = sourceIocCount(s);
                const state = s.state || (s.archived_at ? 'archived' : s.active === false ? 'disabled' : 'active');
                const isArchived = state === 'archived';
                return (
                <tr key={s.id} style={{ ...ui.tr, opacity: state === 'active' ? 1 : 0.72 }}>
	                  <td style={ui.td}>
	                    <span style={{ display: 'inline-flex', borderRadius: 999, padding: '2px 9px', fontSize: 12, fontWeight: 700, fontFamily: "'JetBrains Mono', monospace", ...sourceColorBadgeStyle(s.color || DEFAULT_SOURCE_COLOR) }}>{s.name}</span>
	                  </td>
	                  <td style={ui.td}>{s.default_confidence || '—'}</td>
	                  <td style={ui.td}>{String(s.default_threat_classification || '—').replaceAll('_', ' ')}</td>
	                  <td style={ui.td}>{formatDefaultExpire(s)}</td>
                  <td style={ui.td}>{iocCount.toLocaleString('en-US')}</td>
                  <td style={ui.td}>{formatIocSourceStateLabel(s)}</td>
                  <td style={{ ...ui.td, textAlign: 'right', whiteSpace: 'nowrap' }}>
                    <button type="button" style={ui.btnCompact} onClick={() => openEditModal(s)}>Edit</button>
                    {!isArchived && s.active !== false ? (
                      <button type="button" style={{ ...ui.btnCompact, marginLeft: 6 }} onClick={() => setDisableTarget(s)}>Disable</button>
                    ) : null}
                    {!isArchived && s.active === false ? (
                      <button type="button" style={{ ...ui.btnCompact, marginLeft: 6 }} onClick={() => enableSource(s).catch(() => {})}>Enable</button>
                    ) : null}
                    {!isArchived ? (
                      <button type="button" style={{ ...ui.btnCompact, marginLeft: 6 }} onClick={() => setArchiveTarget(s)}>Archive</button>
                    ) : null}
                    <button
                      type="button"
                      style={{ ...ui.btnCompact, marginLeft: 6, opacity: iocCount > 0 ? 1 : 0.45 }}
                      disabled={iocCount <= 0}
                      onClick={() => openMoveModal(s)}
                    >
                      Move IOCs
                    </button>
                    <button
                      type="button"
                      style={{ ...ui.btnCompact, marginLeft: 6 }}
                      onClick={() => handleDeleteClick(s)}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              );}) : (
                <tr><td colSpan={7} style={{ ...ui.td, padding: 0 }}>
                  <EmptyState
                    title="No IOC sources yet"
                    description="Add a source to track where IOCs come from."
                    ctaLabel="Add Source"
                    canWrite={isAdmin}
                    onCta={openCreateModal}
                  />
                </td></tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {showFormModal ? (
        <ModalOverlay
          zIndex={1100}
          onClose={iocSourceFormModalOnClose({ saving, onClose: closeFormModal })}
        >
          <h3 style={{ ...ui.formTitle, fontSize: 18, marginTop: 0, marginBottom: 16 }}>
            {editing ? 'Edit IOC Source' : 'Add IOC Source'}
          </h3>
          <form onSubmit={submitForm} style={{ display: 'grid', gap: 14 }}>
              {!editing ? (
                <FeedFormField ui={ui} label="Name" helper="3–64 chars: letters, numbers, underscore, hyphen." fullWidth>
                  <input
                    required
                    value={form.name}
                    onChange={(e) => setForm((x) => ({ ...x, name: e.target.value }))}
                    onBlur={() => setForm((x) => ({ ...x, name: normalizeNameInput(x.name) }))}
                    style={ui.input}
                    placeholder="Internal_Hunting"
                  />
                </FeedFormField>
              ) : (
                <FeedFormField ui={ui} label="Name" helper="Source name is immutable after creation." fullWidth>
                  <input value={form.name} readOnly style={{ ...ui.input, opacity: 0.85, cursor: 'not-allowed' }} />
                </FeedFormField>
              )}
              <FeedFormField ui={ui} label="Description" fullWidth>
                <textarea value={form.description} onChange={(e) => setForm((x) => ({ ...x, description: e.target.value }))} style={ui.textarea} rows={2} placeholder="Optional" />
              </FeedFormField>
              <FeedFormField ui={ui} label="Badge Color" fullWidth>
                <SourceColorField
                  value={form.color}
                  onChange={(next) => setForm((x) => ({ ...x, color: next }))}
                  previewLabel={form.name || editing?.name || 'Source'}
                  label=""
                  helper="Leave blank to use the default badge color."
                />
              </FeedFormField>
	              <FeedFormField ui={ui} label="Default Confidence" fullWidth>
                <select value={form.default_confidence} onChange={(e) => setForm((x) => ({ ...x, default_confidence: e.target.value }))} style={ui.select}>
                  <option value="">— None —</option>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                </select>
	              </FeedFormField>
	              <FeedFormField ui={ui} label="Default Threat Classification" helper="Optional but improves AI Insight quality." fullWidth>
	                <select value={form.default_threat_classification || 'unknown'} onChange={(e) => setForm((x) => ({ ...x, default_threat_classification: e.target.value }))} style={ui.select}>
	                  {threatClassOptions.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
	                </select>
	              </FeedFormField>
              <FeedFormField ui={ui} label="Default Expire Policy" fullWidth>
                <select value={form.default_expire_policy} onChange={(e) => setForm((x) => ({ ...x, default_expire_policy: e.target.value }))} style={ui.select}>
                  {IOC_EXPIRE_POLICY_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                </select>
              </FeedFormField>
              {form.default_expire_policy === 'expire_after_days' ? (
                <FeedFormField ui={ui} label="Default Expire Days" fullWidth>
                  <input type="number" min={1} max={3650} required value={form.default_expire_days} onChange={(e) => setForm((x) => ({ ...x, default_expire_days: e.target.value }))} style={ui.input} />
                </FeedFormField>
              ) : null}
              <div style={{ borderTop: '1px solid #1e293b', paddingTop: 10 }}>
                <div style={{ color: '#94a3b8', fontSize: 11, fontWeight: 700, marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.04em' }}>IOC Type Overrides</div>
                <div style={{ color: '#64748b', fontSize: 12, marginBottom: 10, lineHeight: 1.5 }}>
                  Per-type expiration overrides take precedence over the source default.
                </div>
                <div style={{ display: 'grid', gap: 8 }}>
                  {EXPIRATION_TYPE_OVERRIDE_TYPES.map((t) => {
                    const ovr = (typeOverridesDraft && typeOverridesDraft[t.id]) || { mode: 'inherit', ttl_days: '' };
                    const isFixed = ovr.mode === 'fixed_ttl';
                    const setOverride = (patch) => setTypeOverridesDraft((prev) => ({
                      ...prev,
                      [t.id]: { ...ovr, ...patch }
                    }));
                    return (
                      <div key={t.id} style={{ display: 'grid', gridTemplateColumns: '70px 1fr 110px', gap: 8, alignItems: 'center' }}>
                        <span style={{ color: '#e2e8f0', fontSize: 13 }}>{t.label}</span>
                        <select
                          value={ovr.mode}
                          onChange={(e) => setOverride({ mode: e.target.value })}
                          style={ui.select}
                        >
                          {EXPIRATION_TYPE_OVERRIDE_MODES.map((m) => (
                            <option key={m.id} value={m.id}>{m.label}</option>
                          ))}
                        </select>
                        <input
                          type="number"
                          min={1}
                          placeholder="TTL days"
                          value={isFixed ? ovr.ttl_days : ''}
                          disabled={!isFixed}
                          onChange={(e) => setOverride({ ttl_days: e.target.value })}
                          style={{ ...ui.input, opacity: isFixed ? 1 : 0.4 }}
                        />
                      </div>
                    );
                  })}
                </div>
                <div style={{ marginTop: 10, padding: 8, borderRadius: 6, border: '1px solid #1e293b', background: '#0b1220', color: '#94a3b8', fontSize: 12, lineHeight: 1.6 }}>
                  {EXPIRATION_TYPE_OVERRIDE_TYPES.map((t) => {
                    const mockFeedExp = {
                      enabled: form.default_expire_policy === 'expire_after_days',
                      expiration_mode: form.default_expire_policy === 'expire_after_days' ? 'fixed_ttl' : 'never',
                      ttl_days: form.default_expire_days
                    };
                    return <div key={t.id}>{formatTypeOverridePreview(t.label, (typeOverridesDraft || {})[t.id], mockFeedExp)}</div>;
                  })}
                </div>
              </div>
              <FeedFormField ui={ui} label="Active" fullWidth>
                <label style={ui.checkLabel}>
                  <input type="checkbox" checked={form.active} onChange={(e) => setForm((x) => ({ ...x, active: e.target.checked }))} />
                  Source is active (visible in Add IOC)
                </label>
              </FeedFormField>
              {formError ? <div style={{ ...ui.banner, borderColor: '#991b1b', color: '#fca5a5' }}>{formError}</div> : null}
              <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', paddingTop: 16, borderTop: '1px solid #334155' }}>
                <button type="button" style={ui.btn} onClick={closeFormModal} disabled={saving} data-modal-cancel>Cancel</button>
                <button type="submit" style={ui.btnPrimary} disabled={saving}>{saving ? 'Saving…' : (editing ? 'Save' : 'Create Source')}</button>
              </div>
            </form>
        </ModalOverlay>
      ) : null}

      {disableTarget ? (
        <ModalOverlay
          zIndex={1200}
          initialFocus="cancel"
          onClose={iocSourceConfirmModalOnClose({ busy: disableBusy, onClose: () => setDisableTarget(null) })}
        >
          <h3 style={{ ...ui.formTitle, fontSize: 18, marginTop: 0, marginBottom: 10 }}>Disable IOC Source?</h3>
          <p style={{ margin: '0 0 12px', color: '#cbd5e1', lineHeight: 1.55, fontSize: 14 }}>
            This source will no longer be available when adding new IOCs.
          </p>
          <p style={{ margin: '0 0 20px', color: '#94a3b8', lineHeight: 1.55, fontSize: 13 }}>
            Existing IOCs linked to <strong style={{ color: '#e2e8f0' }}>{disableTarget.name}</strong> will not be deleted, expired, or modified.
          </p>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <button type="button" style={ui.btn} disabled={disableBusy} onClick={() => setDisableTarget(null)} data-modal-cancel>Cancel</button>
            <button type="button" style={ui.btn} disabled={disableBusy} onClick={() => confirmDisableSource().catch(() => {})}>
              {disableBusy ? 'Disabling…' : 'Disable Source'}
            </button>
          </div>
        </ModalOverlay>
      ) : null}

      {archiveTarget ? (
        <ModalOverlay
          zIndex={1200}
          initialFocus="cancel"
          onClose={iocSourceConfirmModalOnClose({ busy: archiveBusy, onClose: () => setArchiveTarget(null) })}
        >
          <h3 style={{ ...ui.formTitle, fontSize: 18, marginTop: 0, marginBottom: 10 }}>Archive IOC Source?</h3>
          <p style={{ margin: '0 0 20px', color: '#cbd5e1', lineHeight: 1.55, fontSize: 14 }}>
            Archive this source? Existing IOC evidence will be preserved, but the source will no longer be available when adding new IOCs.
          </p>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <button type="button" style={ui.btn} disabled={archiveBusy} onClick={() => setArchiveTarget(null)} data-modal-cancel>Cancel</button>
            <button type="button" style={ui.btn} disabled={archiveBusy} onClick={() => confirmArchiveSource().catch(() => {})}>
              {archiveBusy ? 'Archiving…' : 'Archive Source'}
            </button>
          </div>
        </ModalOverlay>
      ) : null}

      {deleteTarget ? (
        <ModalOverlay
          zIndex={1200}
          initialFocus="cancel"
          onClose={iocSourceConfirmModalOnClose({ busy: deleteBusy || deletePreviewBusy, onClose: closeDeleteModal })}
        >
            {deleteTarget.deleteMode === 'loading' || deletePreviewBusy ? (
              <>
                <h3 style={{ ...ui.formTitle, fontSize: 18, marginTop: 0, marginBottom: 10 }}>Delete source</h3>
                <p style={{ margin: 0, color: '#94a3b8', lineHeight: 1.55, fontSize: 14 }}>Checking whether this source can be deleted…</p>
              </>
            ) : deleteTarget.deleteMode === 'blocked' ? (
              <>
                <h3 style={{ ...ui.formTitle, fontSize: 18, marginTop: 0, marginBottom: 10 }}>Source contains IOCs</h3>
                <p style={{ margin: '0 0 12px', color: '#cbd5e1', lineHeight: 1.55, fontSize: 14 }}>
                  {deleteTarget.deletePreview?.blocked_message || deleteError || 'This source contains IOC records and cannot be deleted directly. Move the IOCs to another source first.'}
                </p>
                <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                  <button type="button" style={ui.btn} onClick={closeDeleteModal} data-modal-cancel>Cancel</button>
                  <button
                    type="button"
                    style={ui.btnPrimary}
                    onClick={() => {
                      const src = deleteTarget;
                      setDeleteTarget(null);
                      setDeleteError('');
                      openMoveModal(src);
                    }}
                  >
                    Move IOCs
                  </button>
                </div>
              </>
            ) : deleteTarget.deleteMode === 'published_feeds' ? (
              <>
                <h3 style={{ ...ui.formTitle, fontSize: 18, marginTop: 0, marginBottom: 10 }}>Source used by Published Feeds</h3>
                <p style={{ margin: '0 0 12px', color: '#cbd5e1', lineHeight: 1.55, fontSize: 14 }}>
                  {deleteTarget.deletePreview?.blocked_message || deleteError || 'This source is used by Published Feeds and cannot be deleted.'}
                </p>
                {(deleteTarget.deletePreview?.published_feed_dependencies || []).length ? (
                  <ul style={{ margin: '0 0 16px', paddingLeft: 20, color: '#e2e8f0', lineHeight: 1.6, fontSize: 14 }}>
                    {(deleteTarget.deletePreview?.published_feed_dependencies || []).map((dep) => (
                      <li key={dep.id || dep.published_feed_id || dep.name}>{dep.name || dep.published_feed_name}</li>
                    ))}
                  </ul>
                ) : null}
                <p style={{ margin: '0 0 16px', color: '#94a3b8', lineHeight: 1.55, fontSize: 13 }}>
                  Remove this source from those Published Feed filters first.
                </p>
                <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                  <button type="button" style={ui.btn} onClick={closeDeleteModal} data-modal-cancel>Cancel</button>
                  <Link to="/threat-intelligence/published-feeds" style={{ ...ui.btnPrimary, textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }} onClick={closeDeleteModal}>
                    Open Published Feeds
                  </Link>
                </div>
              </>
            ) : (
              <>
                <h3 style={{ ...ui.formTitle, fontSize: 18, marginTop: 0, marginBottom: 10 }}>Delete source</h3>
                <p style={{ margin: '0 0 12px', color: '#cbd5e1', lineHeight: 1.55, fontSize: 14 }}>
                  Delete this unused source? This cannot be undone.
                </p>
                {deleteError ? (
                  <div style={{ ...ui.banner, marginBottom: 16, borderColor: '#991b1b', color: '#fca5a5' }}>{deleteError}</div>
                ) : null}
                <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                  <button type="button" style={ui.btn} disabled={deleteBusy} onClick={closeDeleteModal} data-modal-cancel>Cancel</button>
                  <button type="button" style={ui.btn} disabled={deleteBusy || deleteTarget.deletePreview?.can_delete === false} onClick={() => confirmDeleteSource().catch(() => {})}>
                    {deleteBusy ? 'Deleting…' : 'Delete source'}
                  </button>
                </div>
              </>
            )}
        </ModalOverlay>
      ) : null}

      {moveTarget ? (
        <ModalOverlay
          zIndex={1200}
          onClose={iocSourceConfirmModalOnClose({ busy: moveBusy || movePreviewBusy, onClose: closeMoveModal })}
        >
            <h3 style={{ ...ui.formTitle, fontSize: 18, marginTop: 0, marginBottom: 8 }}>Move IOCs</h3>
            <p style={{ margin: '0 0 16px', color: '#94a3b8', lineHeight: 1.55, fontSize: 13 }}>
              All IOC records linked to this source will be moved to the target source. Move history is preserved in audit logs and IOC details.
            </p>
            <div style={{ display: 'grid', gap: 12 }}>
              <FeedFormField ui={ui} label="Source from" fullWidth>
                <input readOnly value={moveTarget.name} style={{ ...ui.input, opacity: 0.85, cursor: 'not-allowed' }} />
              </FeedFormField>
              <FeedFormField ui={ui} label="Target source" fullWidth>
                <select
                  value={moveForm.target_source_id}
                  onChange={(e) => {
                    setMoveForm((f) => ({ ...f, target_source_id: e.target.value }));
                    setMovePreview(null);
                    setMoveSuccess(null);
                  }}
                  style={ui.select}
                >
                  <option value="">Select target source…</option>
                  {moveTargetOptions.map((s) => (
                    <option key={s.id} value={s.id}>{s.name}</option>
                  ))}
                </select>
              </FeedFormField>
              <label style={{ ...ui.checkLabel, display: 'flex', gap: 8, alignItems: 'flex-start' }}>
                <input
                  type="checkbox"
                  checked={moveForm.apply_target_defaults}
                  onChange={(e) => {
                    setMoveForm((f) => ({ ...f, apply_target_defaults: e.target.checked }));
                    setMovePreview(null);
                    setMoveSuccess(null);
                  }}
                />
                <span>Apply target source defaults (confidence, threat class, expiration)</span>
              </label>
              <label style={{ ...ui.checkLabel, display: 'flex', gap: 8, alignItems: 'flex-start' }}>
                <input
                  type="checkbox"
                  checked={moveForm.archive_source_after_move}
                  onChange={(e) => {
                    setMoveForm((f) => ({ ...f, archive_source_after_move: e.target.checked }));
                    setMovePreview(null);
                  }}
                />
                <span>Archive source after move</span>
              </label>
              {movePreview ? (
                <div style={{ padding: 12, borderRadius: 8, border: '1px solid #334155', background: '#0f172a', fontSize: 13, color: '#cbd5e1', lineHeight: 1.6 }}>
                  <div><strong>Preview</strong></div>
                  <div>IOCs: {movePreview.ioc_count ?? 0}</div>
                  <div>Will move: {movePreview.will_move ?? 0}</div>
                  <div>Will merge: {movePreview.will_merge ?? 0}</div>
                  <div>Will skip: {movePreview.will_skip ?? 0}</div>
                  {movePreview.source_will_be_empty_after_move ? (
                    <div style={{ marginTop: 8, color: '#86efac' }}>Source will be empty after move — you can delete it.</div>
                  ) : null}
                </div>
              ) : null}
              {moveSuccess ? (
                <div style={{ padding: 12, borderRadius: 8, border: '1px solid #166534', background: 'rgba(22,163,74,0.12)', color: '#86efac', fontSize: 13 }}>
                  Move complete — moved {moveSuccess.moved ?? 0}, merged {moveSuccess.merged ?? 0}, skipped {moveSuccess.skipped ?? 0}.
                  Source IOC count: {moveSuccess.source_ioc_count_after ?? 0}. Target IOC count: {moveSuccess.target_ioc_count_after ?? 0}.
                  {moveSuccess.source_ioc_count_after === 0 ? ' You can now delete this source.' : ''}
                  {moveSuccess.archived_source ? ' Source archived.' : ''}
                </div>
              ) : null}
              {moveError ? <div style={{ ...ui.banner, borderColor: '#991b1b', color: '#fca5a5' }}>{moveError}</div> : null}
            </div>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 18 }}>
              <button type="button" style={ui.btn} disabled={moveBusy || movePreviewBusy} onClick={closeMoveModal} data-modal-cancel>Close</button>
              <button type="button" style={ui.btn} disabled={moveBusy || movePreviewBusy || !moveForm.target_source_id} onClick={() => runMovePreview().catch(() => {})}>
                {movePreviewBusy ? 'Previewing…' : 'Preview'}
              </button>
              <button type="button" style={ui.btnPrimary} disabled={moveBusy || movePreviewBusy || !moveForm.target_source_id} onClick={() => confirmMoveSource().catch(() => {})}>
                {moveBusy ? 'Moving…' : 'Confirm Move'}
              </button>
            </div>
        </ModalOverlay>
      ) : null}
    </AppShell>
  );
}

function EnrichmentProvidersPage() {
  return (
    <EnrichmentProvidersPageView
      AppShell={AppShell}
      useSession={useSession}
      useReasonPrompt={useReasonPrompt}
    />
  );
}

function ThreatLibraryPage() {
  return (
    <ThreatLibraryPageView
      AppShell={AppShell}
      useSession={useSession}
    />
  );
}

function ThreatLibraryReportPage() {
  return (
    <ThreatLibraryReportPageView
      AppShell={AppShell}
      useSession={useSession}
    />
  );
}

function ThreatLibraryAiSettingsPage() {
  return (
    <ThreatLibraryAiSettingsView
      AppShell={AppShell}
      useSession={useSession}
    />
  );
}

function SystemHealthPage() {
  return <SystemHealthPageView AppShell={AppShell} />;
}

function BackupRestorePage() {
  return (
    <BackupRestorePageView
      AppShell={AppShell}
      useSession={useSession}
    />
  );
}

function EnrichmentUsagePage() {
  return (
    <EnrichmentUsagePageView
      AppShell={AppShell}
      useSession={useSession}
    />
  );
}

const EMPTY_CREATE_USER_FORM_STATE = { ...EMPTY_CREATE_USER_FORM };

function formatUserDisplayName(u) {
  const t = `${u?.first_name || ''} ${u?.last_name || ''}`.trim();
  return t || 'Not set';
}

function userRoleLabel(role) {
  if (role === 'admin') return 'Admin';
  if (role === 'analyst') return 'Analyst';
  return 'Read Only';
}

function userStatusLabel(status) {
  return String(status || 'active') === 'passive' ? 'Inactive' : 'Active';
}

function userRoleBadgeStyle(role) {
  if (role === 'admin') {
    return {
      display: 'inline-block',
      fontSize: 11,
      fontWeight: 700,
      letterSpacing: '0.04em',
      padding: '4px 10px',
      borderRadius: 6,
      background: 'rgba(185, 28, 28, 0.2)',
      color: '#fca5a5',
      border: '1px solid rgba(127, 29, 29, 0.8)'
    };
  }
  if (role === 'analyst') {
    return {
      display: 'inline-block',
      fontSize: 11,
      fontWeight: 600,
      letterSpacing: '0.03em',
      padding: '4px 10px',
      borderRadius: 6,
      background: 'rgba(37, 99, 235, 0.18)',
      color: '#93c5fd',
      border: '1px solid rgba(29, 78, 216, 0.65)'
    };
  }
  return {
    display: 'inline-block',
    fontSize: 11,
    fontWeight: 600,
    letterSpacing: '0.03em',
    padding: '4px 10px',
    borderRadius: 6,
    background: 'rgba(51, 65, 85, 0.5)',
    color: '#cbd5e1',
    border: '1px solid #475569'
  };
}

function userStatusBadgeStyle(status) {
  if (String(status || 'active') === 'passive') {
    return {
      display: 'inline-block',
      fontSize: 11,
      fontWeight: 600,
      letterSpacing: '0.03em',
      padding: '4px 10px',
      borderRadius: 6,
      background: 'rgba(71, 85, 105, 0.45)',
      color: '#cbd5e1',
      border: '1px solid #64748b'
    };
  }
  return {
    display: 'inline-block',
    fontSize: 11,
    fontWeight: 700,
    letterSpacing: '0.04em',
    padding: '4px 10px',
    borderRadius: 6,
    background: 'rgba(22, 163, 74, 0.2)',
    color: '#86efac',
    border: '1px solid rgba(22, 101, 52, 0.85)'
  };
}

function UserRoleBadge({ role }) {
  return <span style={userRoleBadgeStyle(role)}>{userRoleLabel(role)}</span>;
}

function UserStatusBadge({ status }) {
  return <span style={userStatusBadgeStyle(status)}>{userStatusLabel(status)}</span>;
}

function SystemAdminBadge() {
  return (
    <span
      title="Protected system administrator account"
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 4,
        fontSize: 11,
        fontWeight: 700,
        letterSpacing: '0.04em',
        padding: '4px 10px',
        borderRadius: 6,
        background: 'rgba(124, 58, 237, 0.18)',
        color: '#c4b5fd',
        border: '1px solid rgba(109, 40, 217, 0.7)'
      }}
    >
      <span aria-hidden>🛡</span>System Admin
    </span>
  );
}

function AdministrationSettingsPage() {
  const { role, userId, refreshSession, isAdmin, isSystemAdmin, authState } = useSession();
  const requestConfirm = useAppConfirm();
  const feedback = useAppFeedback();
  const ui = PUBLISHED_FEEDS_UI;
  const updatesUi = settingsLifecycleVisibility({ authState, isSystemAdmin, isAdmin });
  const canManageUpdates = canManageProductUpdates({ authState, isSystemAdmin });
  const showUpdatesSection = updatesUi.showUpdatesSection;
  const [retention, setRetention] = useState(null);
  const [retentionSelection, setRetentionSelection] = useState('365');
  const [retentionCustom, setRetentionCustom] = useState('');
  const [retentionSaving, setRetentionSaving] = useState(false);
  const [retentionError, setRetentionError] = useState('');
  const [timezoneInfo, setTimezoneInfo] = useState({
    system_timezone: getSystemTimezone(),
    timezone_restart_required: false,
    current_utc_time: '',
    current_system_time: '',
    can_edit: false
  });
  const [changeOpen, setChangeOpen] = useState(false);
  const [newTimezone, setNewTimezone] = useState('');
  const [confirmText, setConfirmText] = useState('');
  const [saving, setSaving] = useState(false);
  const [timezoneError, setTimezoneError] = useState('');
  const [timezoneSuccess, setTimezoneSuccess] = useState('');
  const [restartInstructions, setRestartInstructions] = useState(null);
  const [profile, setProfile] = useState({ first_name: '', last_name: '' });
  const [profileBusy, setProfileBusy] = useState(false);
  const [profileError, setProfileError] = useState('');
  const [profileSuccess, setProfileSuccess] = useState('');
  const [productVersion, setProductVersion] = useState(null);
  const [updateStatus, setUpdateStatus] = useState(null);
  const [updateBusy, setUpdateBusy] = useState(false);
  const [updateError, setUpdateError] = useState('');
  const [tlsInfo, setTlsInfo] = useState(null);
  const [tlsError, setTlsError] = useState('');
  const [tlsSuccess, setTlsSuccess] = useState('');
  const [tlsReplaceOpen, setTlsReplaceOpen] = useState(false);
  const [tlsCertFile, setTlsCertFile] = useState(null);
  const [tlsKeyFile, setTlsKeyFile] = useState(null);
  const [tlsChainFile, setTlsChainFile] = useState(null);
  const [tlsSaving, setTlsSaving] = useState(false);

  async function loadProductVersion() {
    try {
      const { data } = await api.get('/system/version');
      setProductVersion(data);
    } catch {
      setProductVersion(null);
    }
  }

  async function loadUpdateStatus() {
    if (!canManageUpdates) return;
    try {
      const { data } = await api.get('/system/updates');
      setUpdateStatus(data);
      setUpdateError('');
    } catch {
      setUpdateStatus(null);
    }
  }

  async function checkForUpdates() {
    if (!canManageUpdates || updateBusy) return;
    setUpdateBusy(true);
    setUpdateError('');
    try {
      const { data } = await api.post('/system/updates/check');
      setUpdateStatus(data);
      const toast = formatUpdateCheckFeedback(data);
      if (toast.kind === 'success') feedback.success(toast.message);
      else if (toast.kind === 'error') feedback.error(toast.message);
      else feedback.info(toast.message);
    } catch (err) {
      setUpdateError(apiErrorMessage(err, 'Failed to check for updates'));
    } finally {
      setUpdateBusy(false);
    }
  }

  async function loadTimezone() {
    const { data } = await api.get('/system/timezone');
    setTimezoneInfo(data);
    if (data?.active_system_timezone || data?.system_timezone) {
      setSystemTimezoneCache(data.active_system_timezone || data.system_timezone);
    }
  }

  useEffect(() => {
    loadTimezone().catch(() => {});
    loadProductVersion().catch(() => {});
  }, []);

  async function loadTlsCertificate() {
    if (!isAdmin) return;
    try {
      const { data } = await api.get('/system/tls-certificate');
      setTlsInfo(data);
      setTlsError('');
    } catch (err) {
      setTlsInfo(null);
      setTlsError(apiErrorMessage(err, 'Failed to load TLS certificate status'));
    }
  }

  useEffect(() => {
    if (!isAdmin) return;
    loadTlsCertificate().catch(() => {});
  }, [isAdmin]);

  async function downloadPublicTlsCertificate() {
    setTlsError('');
    setTlsSuccess('');
    try {
      const res = await api.get('/system/tls-certificate/public', { responseType: 'blob' });
      const blob = new Blob([res.data], { type: 'application/x-pem-file' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'talonhound-certificate.pem';
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      setTlsSuccess('Public certificate downloaded.');
    } catch (err) {
      setTlsError(apiErrorMessage(err, 'Failed to download public certificate'));
    }
  }

  async function replaceTlsCertificate() {
    if (!canReplaceTlsCertificate(tlsInfo) || tlsSaving) return;
    setTlsError('');
    setTlsSuccess('');
    if (!tlsCertFile || !tlsKeyFile) {
      setTlsError('Certificate and private key PEM files are required.');
      return;
    }
    setTlsSaving(true);
    try {
      const certificate_pem = await readPemFile(tlsCertFile);
      const private_key_pem = await readPemFile(tlsKeyFile);
      const chain_pem = tlsChainFile ? await readPemFile(tlsChainFile) : undefined;
      const { data } = await api.post('/system/tls-certificate', {
        certificate_pem,
        private_key_pem,
        chain_pem: chain_pem || undefined
      });
      setTlsInfo(data);
      setTlsReplaceOpen(false);
      setTlsCertFile(null);
      setTlsKeyFile(null);
      setTlsChainFile(null);
      setTlsSuccess('TLS certificate replaced and proxy reloaded.');
      feedback.success('TLS certificate updated');
    } catch (err) {
      setTlsError(apiErrorMessage(err, 'Failed to replace TLS certificate'));
    } finally {
      setTlsSaving(false);
    }
  }

  useEffect(() => {
    if (!canManageUpdates) return;
    loadUpdateStatus().catch(() => {});
  }, [canManageUpdates]);

  async function loadRetention() {
    try {
      const { data } = await api.get('/settings/audit-log-retention');
      setRetention(data);
      setRetentionSelection(retentionSelectionFromDays(data?.retention_days ?? null, data?.preset_days || AUDIT_RETENTION_PRESETS));
      setRetentionCustom(
        data?.retention_days != null && !(data?.preset_days || AUDIT_RETENTION_PRESETS).includes(Number(data.retention_days))
          ? String(data.retention_days)
          : ''
      );
    } catch {
      /* admins without the setting available simply see nothing to edit */
    }
  }

  useEffect(() => {
    if (!isAdmin) return;
    loadRetention().catch(() => {});
  }, [isAdmin]);

  async function saveRetention() {
    setRetentionError('');
    const target = resolveTargetDays(retentionSelection, retentionCustom, retention?.max_days || AUDIT_RETENTION_MAX_DAYS);
    if (!target.ok) {
      setRetentionError(target.error);
      return;
    }
    const currentDays = retention?.retention_days ?? null;
    if (currentDays === target.days) {
      setRetentionError('Retention is already set to that value.');
      return;
    }

    if (isRetentionReduction(currentDays, target.days)) {
      const ok = await requestConfirm({
        title: 'Reduce audit log retention?',
        description:
          'Reducing the audit log retention period may permanently delete existing audit logs during the next cleanup cycle. Deleted audit logs cannot be recovered.',
        detail: `New retention: ${describeRetention(target.days)}`,
        variant: 'danger',
        confirmLabel: 'Reduce retention'
      });
      if (!ok) return;
    }

    setRetentionSaving(true);
    try {
      const payload = target.days == null ? { keep_forever: true } : { retention_days: target.days };
      const { data } = await api.put('/settings/audit-log-retention', payload);
      setRetention(data);
      setRetentionSelection(retentionSelectionFromDays(data?.retention_days ?? null, data?.preset_days || AUDIT_RETENTION_PRESETS));
      feedback.success('Audit log retention updated.');
    } catch (err) {
      setRetentionError(apiErrorMessage(err, 'Failed to update audit log retention'));
    } finally {
      setRetentionSaving(false);
    }
  }

  async function loadSelfProfile() {
    if (role !== 'readonly' || userId == null) return;
    try {
      const { data } = await api.get('/users');
      const u = (data?.users || [])[0];
      if (u) setProfile({ first_name: u.first_name || '', last_name: u.last_name || '' });
    } catch {
      /* ignore */
    }
  }

  useEffect(() => {
    loadSelfProfile().catch(() => {});
  }, [role, userId]);

  async function changeSystemTimezone() {
    setSaving(true);
    setTimezoneError('');
    setTimezoneSuccess('');
    setRestartInstructions(null);
    try {
      const { data } = await api.put('/system/timezone', {
        timezone: newTimezone,
        confirm: true,
        confirmation_text: confirmText
      });
      setSystemTimezoneCache(data.active_system_timezone || data.system_timezone);
      notifyTimezoneChanged();
      setTimezoneSuccess(data.message || 'Timezone change is pending restart');
      setRestartInstructions(data.restart_instructions || null);
      setChangeOpen(false);
      setConfirmText('');
      await loadTimezone();
    } catch (err) {
      setTimezoneError(apiErrorMessage(err, 'Failed to change system timezone'));
    } finally {
      setSaving(false);
    }
  }

  async function saveProfile(e) {
    e.preventDefault();
    if (userId == null) return;
    setProfileBusy(true);
    setProfileError('');
    setProfileSuccess('');
    try {
      await api.put(`/users/${userId}`, {
        first_name: profile.first_name,
        last_name: profile.last_name
      });
      await refreshSession();
      setProfileSuccess('Profile updated.');
    } catch (err) {
      setProfileError(apiErrorMessage(err, 'Failed to update profile'));
    } finally {
      setProfileBusy(false);
    }
  }

  const commitDetail = formatCommitDetail(productVersion);
  const buildDateDetail = formatBuildDateDetail(productVersion);
  const updateNotice = canManageUpdates ? formatUpdateAvailabilityNotice(updateStatus) : null;

  return (
    <AppShell>
      <section style={ui.section}>
        <h1 style={ui.pageTitle}>Settings</h1>

        {updateNotice ? (
          <p style={{ margin: '12px 0 0', fontSize: 13, color: '#cbd5e1' }}>
            {updateNotice} Open Updates below for details. Upgrades are performed on the host with the installer CLI.
          </p>
        ) : null}

        <div style={{ ...ui.formPanel, marginTop: 16 }}>
          <h2 style={{ ...ui.formTitle, marginBottom: 6 }}>Installed Version</h2>
          <p style={{ margin: '0 0 16px', fontSize: 13, color: '#94a3b8', lineHeight: 1.45 }}>
            Official releases are built and published by GitHub Actions.
          </p>
          <div style={{ fontSize: 14, marginBottom: 8 }}>
            <div><strong>{formatProductVersionLabel(productVersion)}</strong></div>
            {productVersion?.channel ? (
              <div style={{ marginTop: 4, color: '#94a3b8' }}>
                <strong>Channel:</strong> {productVersion.channel}
              </div>
            ) : null}
            {commitDetail ? (
              <div style={{ marginTop: 4, color: '#94a3b8' }}>
                <strong>Build commit:</strong> {commitDetail}
              </div>
            ) : null}
            {buildDateDetail ? (
              <div style={{ marginTop: 4, color: '#94a3b8' }}>
                <strong>Build date:</strong> {buildDateDetail}
              </div>
            ) : null}
          </div>
        </div>

        {isAdmin ? (
          <div style={{ ...ui.formPanel, marginTop: 16 }}>
            <h2 style={{ ...ui.formTitle, marginBottom: 6 }}>Threat Library AI</h2>
            <p style={{ margin: '0 0 14px', fontSize: 13, color: '#94a3b8', lineHeight: 1.45 }}>
              Configure the model used to analyze imported reports. External providers receive report text — acknowledge that risk before enabling.
            </p>
            <Link to="/threat-intelligence/threat-library/ai-settings" style={{ ...ui.btnPrimary, textDecoration: 'none' }}>
              Open Threat Library AI Settings
            </Link>
          </div>
        ) : null}

        {showUpdatesSection ? (
          <div style={{ ...ui.formPanel, marginTop: 16 }}>
            <h2 style={{ ...ui.formTitle, marginBottom: 6 }}>Updates</h2>
            {canManageUpdates ? (
              <>
                <p style={{ margin: '0 0 16px', fontSize: 13, color: '#94a3b8', lineHeight: 1.45 }}>
                  Update checks are informational only. Host upgrades use{' '}
                  <code style={{ fontSize: 12 }}>sudo ./installation.sh --upgrade</code>.
                </p>
                <div style={{ fontSize: 14, marginBottom: 12, lineHeight: 1.55 }}>
                  <div>
                    <strong>Current version</strong>
                    <span style={{ marginLeft: 12, color: '#e2e8f0' }}>{updateStatus?.currentVersion || productVersion?.version || '—'}</span>
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <strong>Release channel</strong>
                    <span style={{ marginLeft: 12, color: '#e2e8f0' }}>{formatReleaseChannelLabel(updateStatus?.channel || productVersion?.channel)}</span>
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <strong>Latest version</strong>
                    <span style={{ marginLeft: 12, color: '#e2e8f0' }}>{updateStatus?.latestVersion || '—'}</span>
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <strong>Last checked</strong>
                    <span style={{ marginLeft: 12, color: '#e2e8f0' }}>
                      {updateStatus?.lastCheckedAt ? formatUserDateTime(updateStatus.lastCheckedAt) : '—'}
                    </span>
                  </div>
                  {updateStatus?.status === 'unknown' && updateStatus?.lastSuccessfulCheckAt ? (
                    <div style={{ marginTop: 4 }}>
                      <strong>Last successful check</strong>
                      <span style={{ marginLeft: 12, color: '#e2e8f0' }}>
                        {formatUserDateTime(updateStatus.lastSuccessfulCheckAt)}
                      </span>
                    </div>
                  ) : null}
                  <div style={{ marginTop: 10, color: '#cbd5e1' }}>
                    {formatUpdateStatusMessage(updateStatus)}
                  </div>
                  {updateStatus?.automaticChecksEnabled === false ? (
                    <div style={{ marginTop: 6, fontSize: 13, color: '#94a3b8' }}>
                      Automatic update checking is disabled in configuration.
                    </div>
                  ) : null}
                  {updateError ? (
                    <div style={{ marginTop: 8, color: '#fca5a5', fontSize: 13 }}>{updateError}</div>
                  ) : null}
                </div>
                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    style={ui.btn}
                    disabled={updateBusy}
                    onClick={() => { checkForUpdates().catch(() => {}); }}
                  >
                    {updateBusy ? 'Checking…' : 'Check for Updates'}
                  </button>
                  {updateStatus?.releaseUrl ? (
                    <a
                      href={updateStatus.releaseUrl}
                      target="_blank"
                      rel="noreferrer"
                      style={{ ...ui.btn, textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}
                    >
                      View Release Notes
                    </a>
                  ) : null}
                </div>
              </>
            ) : (
              <>
                <p style={{ margin: '0 0 12px', fontSize: 13, color: '#94a3b8', lineHeight: 1.45 }}>
                  Update checks are informational only.
                </p>
                <p style={{ margin: '0 0 16px', fontSize: 13, color: '#cbd5e1', lineHeight: 1.45 }}>
                  {UPDATE_MANAGEMENT_RESTRICTED_MESSAGE}
                </p>
                <span title={UPDATE_MANAGEMENT_DISABLED_HINT} style={{ display: 'inline-flex' }}>
                  <button
                    type="button"
                    style={ui.btn}
                    disabled
                    aria-disabled="true"
                    title={UPDATE_MANAGEMENT_DISABLED_HINT}
                    onClick={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                    }}
                  >
                    Check for Updates
                  </button>
                </span>
              </>
            )}
          </div>
        ) : null}

        <div style={{ ...ui.formPanel, marginTop: 16 }}>
          <h2 style={{ ...ui.formTitle, marginBottom: 6 }}>System Timezone</h2>
          <p style={{ margin: '0 0 16px', fontSize: 13, color: '#94a3b8', lineHeight: 1.45 }}>
            Configured during initial setup. Used for every timestamp in the UI, API responses,
            schedules, logs, and exports. Browser timezone is never used.
          </p>
          <div style={{ fontSize: 14, marginBottom: 8 }}>
            <div><strong>Active timezone:</strong> {timezoneInfo.active_system_timezone || timezoneInfo.system_timezone || '—'}</div>
            <div style={{ marginTop: 4 }}>
              <strong>Pending timezone:</strong>{' '}
              {timezoneInfo.pending_system_timezone || 'None'}
            </div>
            <div style={{ marginTop: 4 }}>
              <strong>Status:</strong>{' '}
              {timezoneInfo.timezone_restart_required
                ? 'Restart required'
                : (timezoneInfo.timezone_configuration_required ? 'Configuration required' : 'Healthy')}
            </div>
            <div style={{ color: '#94a3b8', marginTop: 6 }}>
              Current UTC: {formatCurrentUtc(timezoneInfo)}
            </div>
            <div style={{ color: '#94a3b8' }}>
              Current active system time: {formatCurrentSystemTime(timezoneInfo)}
            </div>
            {timezoneInfo.timezone_restart_required ? (
              <div style={{ marginTop: 10, color: '#fbbf24' }}>
                Timezone change is pending restart. Runtime continues using the active timezone until promotion.
              </div>
            ) : null}
          </div>
          {canChangeSystemTimezone(timezoneInfo) ? (
            <div style={{ marginTop: 12 }}>
              {!changeOpen ? (
                <button type="button" style={ui.btnPrimary} onClick={() => setChangeOpen(true)}>
                  Change System Timezone
                </button>
              ) : (
                <div style={{ border: '1px solid #334155', borderRadius: 8, padding: 14, background: '#0b1220' }}>
                  <p style={{ marginTop: 0, color: '#fde68a', fontSize: 13, lineHeight: 1.5 }}>
                    Changing timezone affects display, schedules, logs, and exports. Historical TIMESTAMPTZ
                    values are not rewritten. A full application restart (Docker Compose recreate or Kubernetes
                    rollout) is required. Type CHANGE SYSTEM TIMEZONE to confirm.
                  </p>
                  <TimezoneSelector
                    value={newTimezone}
                    onChange={setNewTimezone}
                    id="admin-system-timezone"
                    filterId="admin-system-timezone-filter"
                    placeholder="Select…"
                    selectLabel="New timezone"
                    styles={{
                      label: ui.label,
                      input: { ...ui.input, maxWidth: 400, marginBottom: 10 },
                      select: { ...ui.select, maxWidth: 400, marginBottom: 10 },
                      error: { color: '#fca5a5', marginBottom: 10, fontSize: 13 },
                      muted: { color: '#94a3b8', marginBottom: 10, fontSize: 13 }
                    }}
                  />
                  <label style={ui.label}>Confirmation</label>
                  <input
                    value={confirmText}
                    onChange={(e) => setConfirmText(e.target.value)}
                    placeholder="CHANGE SYSTEM TIMEZONE"
                    style={{ ...ui.input, maxWidth: 400, marginBottom: 12 }}
                  />
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button
                      type="button"
                      style={ui.btnPrimary}
                      disabled={saving || !newTimezone || confirmText !== 'CHANGE SYSTEM TIMEZONE'}
                      onClick={() => changeSystemTimezone().catch(() => {})}
                    >
                      {saving ? 'Saving…' : 'Confirm timezone change'}
                    </button>
                    <button type="button" onClick={() => setChangeOpen(false)}>Cancel</button>
                  </div>
                </div>
              )}
            </div>
          ) : null}
          {timezoneError ? (
            <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
              {timezoneError}
            </div>
          ) : null}
          {timezoneSuccess ? (
            <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #166534', color: '#86efac', background: 'rgba(22,101,52,0.2)', fontSize: 13 }}>
              {timezoneSuccess}
            </div>
          ) : null}
          {restartInstructions ? (
            <pre style={{ marginTop: 12, padding: 12, background: '#020617', borderRadius: 8, fontSize: 12, overflow: 'auto', color: '#cbd5e1' }}>
{`Docker Compose:\n${restartInstructions.docker_compose}\n\nKubernetes:\n${restartInstructions.kubernetes}`}
            </pre>
          ) : null}
        </div>

        {isAdmin ? (
          <div style={{ ...ui.formPanel, marginTop: 16 }}>
            <h2 style={{ ...ui.formTitle, marginBottom: 6 }}>TLS Certificate</h2>
            <p style={{ margin: '0 0 16px', fontSize: 13, color: '#94a3b8', lineHeight: 1.45 }}>
              HTTPS certificate for the TalonHound web UI, API, and MCP endpoint.
              Use this public certificate when a client needs to explicitly trust TalonHound&apos;s
              self-signed HTTPS certificate.
            </p>
            {tlsInfo ? (
              <div style={{ fontSize: 14, marginBottom: 12, lineHeight: 1.55 }}>
                <div>
                  <strong>Status:</strong>{' '}
                  <span style={{
                    color: tlsStatusTone(tlsInfo.status) === 'ok' ? '#86efac'
                      : tlsStatusTone(tlsInfo.status) === 'warn' ? '#fbbf24'
                        : tlsStatusTone(tlsInfo.status) === 'error' ? '#fca5a5' : '#94a3b8'
                  }}>
                    {formatTlsStatusLabel(tlsInfo.status)}
                  </span>
                </div>
                <div><strong>Issued To:</strong> {tlsInfo.subject_cn || tlsInfo.subject || '—'}</div>
                <div><strong>Issuer:</strong> {tlsInfo.issuer_cn || tlsInfo.issuer || '—'}</div>
                <div><strong>Valid From:</strong> {tlsInfo.valid_from ? formatUserDateTime(tlsInfo.valid_from) : '—'}</div>
                <div><strong>Valid Until:</strong> {tlsInfo.valid_until ? formatUserDateTime(tlsInfo.valid_until) : '—'}</div>
                <div>
                  <strong>Subject Alternative Names:</strong>{' '}
                  {[...(tlsInfo.dns_names || []), ...(tlsInfo.ip_addresses || [])].join(', ') || '—'}
                </div>
                <div style={{ wordBreak: 'break-all' }}>
                  <strong>Fingerprint (SHA-256):</strong> {tlsInfo.fingerprint_sha256 || '—'}
                </div>
                <div><strong>Key algorithm:</strong> {tlsInfo.key_algorithm || '—'}</div>
                <div><strong>Certificate Source:</strong> {describeTlsSource(tlsInfo.source)}</div>
                {tlsStatusTone(tlsInfo.status) === 'warn' ? (
                  <div style={{ marginTop: 10, color: '#fbbf24' }}>
                    This certificate expires soon. Plan a replacement before it becomes invalid.
                  </div>
                ) : null}
                {tlsStatusTone(tlsInfo.status) === 'error' ? (
                  <div style={{ marginTop: 10, color: '#fca5a5' }}>
                    This certificate is not valid for new TLS connections. Replace it as soon as possible.
                  </div>
                ) : null}
              </div>
            ) : (
              <p style={{ fontSize: 13, color: '#94a3b8' }}>
                {tlsError || 'Certificate metadata is unavailable.'}
              </p>
            )}
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 8 }}>
              <button type="button" style={ui.btnPrimary} onClick={() => downloadPublicTlsCertificate().catch(() => {})}>
                Download Public Certificate
              </button>
              {canReplaceTlsCertificate(tlsInfo) ? (
                <button type="button" onClick={() => { setTlsReplaceOpen((v) => !v); setTlsError(''); setTlsSuccess(''); }}>
                  {tlsReplaceOpen ? 'Cancel Replace' : 'Replace Certificate'}
                </button>
              ) : (
                <span style={{ fontSize: 13, color: '#94a3b8', alignSelf: 'center' }}>
                  Only the System Administrator can replace the TLS certificate.
                </span>
              )}
            </div>
            {tlsReplaceOpen && canReplaceTlsCertificate(tlsInfo) ? (
              <div style={{ marginTop: 14, border: '1px solid #334155', borderRadius: 8, padding: 14, background: '#0b1220' }}>
                <p style={{ marginTop: 0, color: '#fde68a', fontSize: 13, lineHeight: 1.5 }}>
                  Upload PEM files only. The private key is validated, then written with restricted permissions
                  and never returned by the API. A failed activation restores the previous certificate.
                </p>
                <label style={ui.label}>Server certificate (PEM) *</label>
                <input
                  type="file"
                  accept=".pem,.crt,.cer,application/x-pem-file,application/x-x509-ca-cert,text/plain"
                  onChange={(e) => setTlsCertFile(e.target.files?.[0] || null)}
                  style={{ ...ui.input, maxWidth: 420, marginBottom: 10 }}
                />
                <label style={ui.label}>Private key (PEM) *</label>
                <input
                  type="file"
                  accept=".pem,.key,application/x-pem-file,text/plain"
                  onChange={(e) => setTlsKeyFile(e.target.files?.[0] || null)}
                  style={{ ...ui.input, maxWidth: 420, marginBottom: 10 }}
                />
                <label style={ui.label}>Certificate chain / intermediates (PEM, optional)</label>
                <input
                  type="file"
                  accept=".pem,.crt,.cer,application/x-pem-file,text/plain"
                  onChange={(e) => setTlsChainFile(e.target.files?.[0] || null)}
                  style={{ ...ui.input, maxWidth: 420, marginBottom: 12 }}
                />
                <button
                  type="button"
                  style={ui.btnPrimary}
                  disabled={tlsSaving || !tlsCertFile || !tlsKeyFile}
                  onClick={() => replaceTlsCertificate().catch(() => {})}
                >
                  {tlsSaving ? 'Validating & applying…' : 'Apply Certificate'}
                </button>
              </div>
            ) : null}
            {tlsError ? (
              <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
                {tlsError}
              </div>
            ) : null}
            {tlsSuccess ? (
              <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #166534', color: '#86efac', background: 'rgba(22,101,52,0.2)', fontSize: 13 }}>
                {tlsSuccess}
              </div>
            ) : null}
          </div>
        ) : null}

        {isAdmin && retention ? (
          <div style={{ ...ui.formPanel, marginTop: 16 }}>
            <h2 style={{ ...ui.formTitle, marginBottom: 6 }}>Audit Log Retention</h2>
            <p style={{ margin: '0 0 16px', fontSize: 13, color: '#94a3b8', lineHeight: 1.45 }}>
              Audit log entries older than the configured retention period are permanently deleted.
            </p>
            <div style={{ fontSize: 14, marginBottom: 12 }}>
              <div>
                <strong>Current retention:</strong>{' '}
                {describeRetention(retention.retention_days ?? null)}
              </div>
              {retention.last_cleanup_at ? (
                <div style={{ color: '#94a3b8', marginTop: 4 }}>
                  Last cleanup: {formatUserDateTime(retention.last_cleanup_at)}
                </div>
              ) : null}
            </div>

            {retention.can_edit ? (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'flex-end' }}>
                <div>
                  <label style={ui.label}>Retention period</label>
                  <select
                    value={retentionSelection}
                    onChange={(e) => { setRetentionSelection(e.target.value); setRetentionError(''); }}
                    style={{ ...ui.select, maxWidth: 260 }}
                  >
                    {(retention.preset_days || AUDIT_RETENTION_PRESETS).map((d) => (
                      <option key={d} value={String(d)}>{d} days</option>
                    ))}
                    <option value={AUDIT_RETENTION_CUSTOM}>Custom…</option>
                    <option value={AUDIT_RETENTION_KEEP_FOREVER}>Keep forever</option>
                  </select>
                </div>
                {retentionSelection === AUDIT_RETENTION_CUSTOM ? (
                  <div>
                    <label style={ui.label}>Custom days</label>
                    <input
                      type="number"
                      min="1"
                      step="1"
                      value={retentionCustom}
                      onChange={(e) => { setRetentionCustom(e.target.value); setRetentionError(''); }}
                      placeholder="e.g. 120"
                      style={{ ...ui.input, maxWidth: 160 }}
                    />
                  </div>
                ) : null}
                <button
                  type="button"
                  style={ui.btnPrimary}
                  disabled={retentionSaving}
                  onClick={() => saveRetention().catch(() => {})}
                >
                  {retentionSaving ? 'Saving…' : 'Save retention'}
                </button>
              </div>
            ) : (
              <p style={{ fontSize: 13, color: '#94a3b8' }}>
                Only the System Administrator can change audit log retention.
              </p>
            )}
            {retentionError ? (
              <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
                {retentionError}
              </div>
            ) : null}
          </div>
        ) : null}

        {role === 'readonly' && userId != null ? (
          <div style={{ ...ui.formPanel, marginTop: 16 }}>
            <h2 style={{ ...ui.formTitle, marginBottom: 16 }}>Your profile</h2>
            <form onSubmit={saveProfile} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 20, maxWidth: 560 }}>
              <div>
                <label htmlFor="profile-fn" style={ui.label}>First name</label>
                <input
                  id="profile-fn"
                  value={profile.first_name}
                  onChange={(e) => setProfile((p) => ({ ...p, first_name: e.target.value }))}
                  style={ui.input}
                  autoComplete="given-name"
                />
              </div>
              <div>
                <label htmlFor="profile-ln" style={ui.label}>Last name</label>
                <input
                  id="profile-ln"
                  value={profile.last_name}
                  onChange={(e) => setProfile((p) => ({ ...p, last_name: e.target.value }))}
                  style={ui.input}
                  autoComplete="family-name"
                />
              </div>
              <div style={{ gridColumn: '1 / -1' }}>
                <button
                  type="submit"
                  disabled={profileBusy}
                  style={{
                    ...ui.btnPrimary,
                    opacity: profileBusy ? 0.75 : 1,
                    cursor: profileBusy ? 'wait' : 'pointer'
                  }}
                >
                  {profileBusy ? 'Saving…' : 'Update name'}
                </button>
              </div>
            </form>
            {profileError ? (
              <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}>
                {profileError}
              </div>
            ) : null}
            {profileSuccess ? (
              <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #166534', color: '#86efac', background: 'rgba(22,101,52,0.2)', fontSize: 13 }}>
                {profileSuccess}
              </div>
            ) : null}
          </div>
        ) : null}
      </section>
    </AppShell>
  );
}

function CreateUserModal({ onClose, onCreated }) {
  const ui = PUBLISHED_FEEDS_UI;
  const [form, setForm] = useState(() => ({ ...EMPTY_CREATE_USER_FORM_STATE }));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const firstNameRef = useRef(null);
  const usernameRef = useRef(null);
  const passwordRef = useRef(null);
  const canSubmit = isCreateUserFormValid(form) && !saving;

  async function submit(e) {
    e.preventDefault();
    if (!isCreateUserFormValid(form) || saving) return;
    const payload = buildCreateUserPayload(form);
    setSaving(true);
    setError('');
    try {
      await api.post('/users', payload);
      onClose?.();
      onCreated?.();
    } catch (err) {
      const status = Number(err?.response?.status || 0);
      const backendMsg = String(err?.response?.data?.message || '').trim();
      const msg = createUserErrorMessage({ status, message: backendMsg || err?.message });
      setError(msg);
      const focusField = createUserErrorFocusField(msg);
      window.setTimeout(() => {
        if (focusField === 'password') passwordRef.current?.focus?.();
        else usernameRef.current?.focus?.();
      }, 0);
    } finally {
      setSaving(false);
    }
  }

  const footer = (
    <>
      <button
        type="button"
        className={buttonClassName({ variant: 'secondary' })}
        data-modal-cancel
        onClick={onClose}
        disabled={saving}
      >
        Cancel
      </button>
      <button
        type="submit"
        form="create-user-form"
        className={buttonClassName({ variant: 'primary' })}
        disabled={!canSubmit}
      >
        {saving ? 'Creating…' : 'Create User'}
      </button>
    </>
  );

  return (
    <ModalOverlay
      size="sm"
      title="Create User"
      onClose={saving ? undefined : onClose}
      initialFocusRef={firstNameRef}
      footer={footer}
    >
      <form id="create-user-form" onSubmit={submit} noValidate>
        {/* Ensures Enter submits when the primary button lives in the sticky footer */}
        <button type="submit" disabled={!canSubmit} tabIndex={-1} aria-hidden="true" style={{ position: 'absolute', width: 1, height: 1, padding: 0, margin: -1, overflow: 'hidden', clip: 'rect(0,0,0,0)', border: 0 }} />
        <div className="create-user-name-row">
          <FeedFormField ui={ui} label="First name" fieldId="create-user-first-name">
            <input
              ref={firstNameRef}
              value={form.first_name}
              onChange={(e) => setForm((x) => ({ ...x, first_name: e.target.value }))}
              style={ui.input}
              autoComplete="given-name"
            />
          </FeedFormField>
          <FeedFormField ui={ui} label="Last name" fieldId="create-user-last-name">
            <input
              value={form.last_name}
              onChange={(e) => setForm((x) => ({ ...x, last_name: e.target.value }))}
              style={ui.input}
              autoComplete="family-name"
            />
          </FeedFormField>
        </div>
        <FeedFormField ui={ui} label="Username" fullWidth required fieldId="create-user-username">
          <input
            ref={usernameRef}
            value={form.username}
            onChange={(e) => setForm((x) => ({ ...x, username: e.target.value }))}
            style={ui.input}
            autoComplete="username"
          />
        </FeedFormField>
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto', gap: 8, alignItems: 'end', marginBottom: 12 }}>
          <FeedFormField ui={ui} label="Password" required fieldId="create-user-password">
            <input
              ref={passwordRef}
              type={showPassword ? 'text' : 'password'}
              value={form.password}
              onChange={(e) => setForm((x) => ({ ...x, password: e.target.value }))}
              style={ui.input}
              autoComplete="new-password"
            />
          </FeedFormField>
          <button
            type="button"
            className={buttonClassName({ variant: 'secondary', size: 'sm' })}
            onClick={() => setShowPassword((v) => !v)}
            aria-pressed={showPassword}
            aria-label={showPassword ? 'Hide password' : 'Show password'}
            style={{ marginBottom: 0, height: 40, whiteSpace: 'nowrap' }}
          >
            {showPassword ? 'Hide' : 'Show'}
          </button>
        </div>
        <FeedFormField ui={ui} label="User Role" fullWidth fieldId="create-user-role">
          <select
            value={form.role}
            onChange={(e) => setForm((x) => ({ ...x, role: e.target.value }))}
            style={ui.select}
          >
            {CREATE_USER_ROLES.map((r) => (
              <option key={r.value} value={r.value}>{r.label}</option>
            ))}
          </select>
        </FeedFormField>
        {error ? (
          <div
            role="alert"
            style={{ marginTop: 4, marginBottom: 4, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}
          >
            {error}
          </div>
        ) : null}
      </form>
    </ModalOverlay>
  );
}

function DeleteUserConfirmModal({ user, submitting, onCancel, onConfirm }) {
  const copy = deleteUserConfirmCopy(user?.username);
  const footer = (
    <>
      <button
        type="button"
        className={buttonClassName({ variant: 'secondary' })}
        data-modal-cancel
        onClick={onCancel}
        disabled={submitting}
      >
        Cancel
      </button>
      <button
        type="button"
        className={buttonClassName({ variant: 'dangerSolid' })}
        onClick={onConfirm}
        disabled={submitting}
      >
        {submitting ? 'Deleting…' : 'Delete'}
      </button>
    </>
  );
  return (
    <ModalOverlay
      size="sm"
      title={copy.title}
      description={copy.description}
      onClose={submitting ? undefined : onCancel}
      initialFocus="cancel"
      footer={footer}
    >
      {null}
    </ModalOverlay>
  );
}

function UsersTable({ users, usersLoading, userId, isAdmin, statusBusyId, resetBusyId, onSetStatus, onRemove, onResetPassword, onChangePassword, onCreateUser }) {
  const ui = PUBLISHED_FEEDS_UI;

  if (usersLoading) {
    return <div style={{ color: '#94a3b8', padding: '12px 0' }}>Loading…</div>;
  }
  if (!users.length) {
    return (
      <EmptyState
        title="No users yet"
        description="Create a user account to give someone access to the platform."
        ctaLabel="Create User"
        canWrite={isAdmin}
        onCta={onCreateUser}
      />
    );
  }

  return (
    <div style={{ overflowX: 'auto' }}>
      <table className="ioc-table users-table" style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
        <thead>
          <tr style={ui.thead}>
            <th style={ui.th}>Username</th>
            <th style={ui.th}>Name</th>
            <th style={ui.th}>Role</th>
            <th style={ui.th}>Status</th>
            <th style={{ ...ui.th, textAlign: 'right' }}>Actions</th>
          </tr>
        </thead>
        <tbody>
          {users.map((u) => {
            const isPassive = String(u.status || 'active') === 'passive';
            const isOwnRow = userId != null && String(userId) === String(u.id);
            const busy = statusBusyId === u.id;
            const passwordAction = resolveRowPasswordAction({ isAdmin, isOwnRow, status: u.status });
            const resetBusy = resetBusyId === u.id;
            const controls = resolveUserRowControls({
              isSystemAdmin: u.is_system_admin,
              isOwnRow,
              statusBusy: busy
            });
            return (
              <tr key={u.id} style={{ ...ui.tr, opacity: isPassive ? 0.62 : 1 }}>
                <td style={{ ...ui.td, fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace" }}>{u.username}</td>
                <td style={ui.td}>{formatUserDisplayName(u)}</td>
                <td style={ui.td}>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                    <UserRoleBadge role={u.role} />
                    {controls.showProtectedBadge ? <SystemAdminBadge /> : null}
                  </div>
                </td>
                <td style={ui.td}><UserStatusBadge status={u.status} /></td>
                <td style={{ ...ui.td, textAlign: 'right' }}>
                  <div className="users-row-actions">
                    {passwordAction === 'change' ? (
                      <button
                        type="button"
                        className={buttonClassName({ variant: 'secondary', size: 'sm' })}
                        onClick={() => onChangePassword(u)}
                        title="Change your own password"
                      >
                        Change Password
                      </button>
                    ) : null}
                    {passwordAction === 'reset' ? (
                      <button
                        type="button"
                        className={buttonClassName({ variant: 'secondary', size: 'sm' })}
                        onClick={() => onResetPassword(u)}
                        disabled={resetBusy}
                        title="Generate a temporary password and force a change at next login"
                      >
                        {resetBusy ? '…' : 'Reset Password'}
                      </button>
                    ) : null}
                    {!isPassive ? (
                      <button
                        type="button"
                        className={buttonClassName({ variant: 'secondary', size: 'sm' })}
                        onClick={() => onSetStatus(u.id, 'passive')}
                        disabled={controls.deactivateDisabled}
                        title={controls.deactivateTitle}
                      >
                        {busy ? '…' : 'Deactivate'}
                      </button>
                    ) : (
                      <button
                        type="button"
                        className={buttonClassName({ variant: 'secondary', size: 'sm' })}
                        onClick={() => onSetStatus(u.id, 'active')}
                        disabled={busy}
                        title="Activate user"
                      >
                        {busy ? '…' : 'Activate'}
                      </button>
                    )}
                    <button
                      type="button"
                      className={buttonClassName({ variant: 'danger', size: 'sm' })}
                      onClick={() => onRemove(u)}
                      disabled={controls.deleteDisabled}
                      title={controls.deleteTitle}
                    >
                      Delete
                    </button>
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function UsersPage() {
  const { isAdmin, userId } = useSession();
  const requestRequiredReason = useReasonPrompt();
  const requestConfirm = useAppConfirm();
  const feedback = useAppFeedback();
  const ui = PUBLISHED_FEEDS_UI;
  const [users, setUsers] = useState([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [statusBusyId, setStatusBusyId] = useState(null);
  const [resetBusyId, setResetBusyId] = useState(null);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [actionError, setActionError] = useState('');
  // Target user awaiting reset confirmation.
  const [resetConfirmUser, setResetConfirmUser] = useState(null);
  // Signed-in user's own row Change Password modal (self-service).
  const [changePwOpen, setChangePwOpen] = useState(false);
  // One-time temporary password result. `password` lives only in memory.
  const [resetResult, setResetResult] = useState(clearTemporaryPasswordState());
  const [deleteConfirmUser, setDeleteConfirmUser] = useState(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  async function loadUsers() {
    setUsersLoading(true);
    setActionError('');
    try {
      const { data } = await api.get('/users');
      setUsers(data?.users || []);
    } catch (err) {
      setUsers([]);
      setActionError(apiErrorMessage(err, 'Failed to load users'));
    } finally {
      setUsersLoading(false);
    }
  }

  useEffect(() => {
    if (!isAdmin) return;
    loadUsers().catch(() => {});
  }, [isAdmin]);

  function openCreateModal() {
    setActionError('');
    setShowCreateModal(true);
  }

  function closeCreateModal() {
    setShowCreateModal(false);
  }

  async function handleUserCreated() {
    feedback.success('User created successfully.');
    await loadUsers();
  }

  function requestDeleteUser(user) {
    setActionError('');
    setDeleteConfirmUser(user || null);
  }

  function closeDeleteConfirm() {
    if (deleteBusy) return;
    setDeleteConfirmUser(null);
  }

  async function confirmDeleteUser() {
    const target = deleteConfirmUser;
    if (!target?.id || deleteBusy) return;
    setDeleteBusy(true);
    setActionError('');
    try {
      await api.delete(`/users/${target.id}`);
      setDeleteConfirmUser(null);
      await loadUsers();
    } catch (err) {
      setActionError(apiErrorMessage(err, 'Failed to delete user'));
      setDeleteConfirmUser(null);
    } finally {
      setDeleteBusy(false);
    }
  }

  async function setUserStatus(targetId, next) {
    const isDeactivate = next === 'passive';
    const ok = await requestConfirm({
      title: isDeactivate ? 'Deactivate user?' : 'Activate user?',
      description: isDeactivate
        ? 'Are you sure you want to deactivate this user?'
        : 'Are you sure you want to activate this user?',
      variant: isDeactivate ? 'warning' : 'primary',
      confirmLabel: isDeactivate ? 'Deactivate' : 'Activate'
    });
    if (!ok) return;
    const reason = await requestRequiredReason(isDeactivate ? 'Deactivate user' : 'Activate user');
    if (!reason) return;
    setStatusBusyId(targetId);
    setActionError('');
    try {
      await api.patch(`/users/${targetId}/status`, { status: next, reason });
      await loadUsers();
    } catch (err) {
      setActionError(apiErrorMessage(err, 'Failed to update status'));
    } finally {
      setStatusBusyId(null);
    }
  }

  function openResetConfirm(u) {
    setActionError('');
    setResetConfirmUser(u);
  }

  function openChangePassword() {
    setActionError('');
    setChangePwOpen(true);
  }

  function handleOwnPasswordChanged() {
    setChangePwOpen(false);
    feedback.success('Your password has been changed successfully.');
  }

  function closeResetConfirm() {
    setResetConfirmUser(null);
  }

  function closeResetResult() {
    // Scrub the one-time secret from state on close.
    setResetResult(clearTemporaryPasswordState());
  }

  async function confirmResetPassword() {
    const target = resetConfirmUser;
    if (!target) return;
    setResetConfirmUser(null);
    setResetBusyId(target.id);
    setActionError('');
    try {
      const { data } = await api.post(`/admin/users/${target.id}/reset-password`);
      setResetResult({ open: true, username: target.username, password: String(data?.temporary_password || '') });
    } catch (err) {
      // On failure never open the password dialog; surface via the existing banner.
      setActionError(apiErrorMessage(err, 'Failed to reset password'));
    } finally {
      setResetBusyId(null);
    }
  }

  if (!isAdmin) {
    return (
      <AppShell>
        <section style={ui.section}>
          <h1 style={ui.pageTitle}>Users</h1>
          <p style={ui.pageSub}>Admin access required.</p>
        </section>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <section style={ui.section}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h1 style={ui.pageTitle}>Users</h1>
          </div>
          <button type="button" className={buttonClassName({ variant: 'primary' })} onClick={openCreateModal}>+ Create User</button>
        </div>

        {actionError ? (
          <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5', background: 'rgba(127,29,29,0.18)' }}>
            {actionError}
          </div>
        ) : null}

        <div style={{ ...ui.formPanel, marginTop: 16 }}>
          <UsersTable
            users={users}
            usersLoading={usersLoading}
            userId={userId}
            isAdmin={isAdmin}
            statusBusyId={statusBusyId}
            resetBusyId={resetBusyId}
            onSetStatus={setUserStatus}
            onRemove={requestDeleteUser}
            onResetPassword={openResetConfirm}
            onChangePassword={openChangePassword}
            onCreateUser={openCreateModal}
          />
        </div>
      </section>

      {showCreateModal ? (
        <CreateUserModal
          onClose={closeCreateModal}
          onCreated={handleUserCreated}
        />
      ) : null}

      {deleteConfirmUser ? (
        <DeleteUserConfirmModal
          user={deleteConfirmUser}
          submitting={deleteBusy}
          onCancel={closeDeleteConfirm}
          onConfirm={() => { confirmDeleteUser().catch(() => {}); }}
        />
      ) : null}

      {changePwOpen ? (
        <SelfChangePasswordModal
          onClose={() => setChangePwOpen(false)}
          onChanged={handleOwnPasswordChanged}
        />
      ) : null}

      {resetConfirmUser ? (
        <ResetPasswordConfirmModal
          user={resetConfirmUser}
          onCancel={closeResetConfirm}
          onConfirm={confirmResetPassword}
        />
      ) : null}

      {resetResult.open ? (
        <ResetPasswordResultModal
          username={resetResult.username}
          password={resetResult.password}
          onClose={closeResetResult}
        />
      ) : null}
    </AppShell>
  );
}

function ResetPasswordConfirmModal({ user, onCancel, onConfirm }) {
  const name = user?.username || 'this user';
  return (
    <ModalOverlay
      size="sm"
      title="Reset password"
      description={`A new temporary password will be generated for ${name}. The user will be required to change it at the next login.`}
      onClose={onCancel}
      initialFocus="cancel"
      footer={(
        <>
          <button type="button" className={buttonClassName({ variant: 'secondary' })} data-modal-cancel onClick={onCancel}>Cancel</button>
          <button type="button" className={buttonClassName({ variant: 'primary' })} onClick={onConfirm}>Reset Password</button>
        </>
      )}
    >
      {null}
    </ModalOverlay>
  );
}

/**
 * Shared self-service change-password form used by both the standalone
 * ChangePasswordPage and the Users-page modal. Owns the field state, validation,
 * API call, loading and error display (all via ./lib/changePasswordForm.js) so
 * there is a single source of truth. Presentation differs by `variant`:
 *   - 'auth'  : login-shell markup for the full-page forced-change flow.
 *   - 'modal' : PUBLISHED_FEEDS_UI markup with a Cancel button for the modal.
 * `onSuccess` runs after a successful change (and session refresh); the caller
 * decides what that means (navigate away vs. close the modal + show a banner).
 */
function ChangePasswordForm({ variant = 'auth', onSuccess, onCancel }) {
  const ui = PUBLISHED_FEEDS_UI;
  const { refreshSession } = useSession();
  const [form, setForm] = useState({ currentPassword: '', newPassword: '', confirmPassword: '' });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const update = (key) => (e) => setForm((x) => ({ ...x, [key]: e.target.value }));

  async function onSubmit(e) {
    e.preventDefault();
    setError('');
    setSaving(true);
    const result = await submitChangePassword(api, form);
    if (!result.ok) {
      setError(result.error);
      setSaving(false);
      return;
    }
    await refreshSession().catch(() => {});
    // Leave `saving` true: the caller navigates away or unmounts the modal.
    await onSuccess?.();
  }

  if (variant === 'modal') {
    return (
      <form onSubmit={onSubmit} noValidate>
        <FeedFormField ui={ui} label="Current password" fullWidth>
          <input required type="password" value={form.currentPassword} onChange={update('currentPassword')} style={ui.input} autoComplete="current-password" />
        </FeedFormField>
        <FeedFormField ui={ui} label="New password" fullWidth>
          <input required type="password" value={form.newPassword} onChange={update('newPassword')} style={ui.input} autoComplete="new-password" />
        </FeedFormField>
        <FeedFormField ui={ui} label="Confirm new password" fullWidth>
          <input required type="password" value={form.confirmPassword} onChange={update('confirmPassword')} style={ui.input} autoComplete="new-password" />
        </FeedFormField>
        {error ? (
          <div style={{ marginTop: 12, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }} role="alert">
            {error}
          </div>
        ) : null}
        <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 16, paddingTop: 16, borderTop: '1px solid #334155' }}>
          <button type="button" className={buttonClassName({ variant: 'secondary' })} data-modal-cancel onClick={onCancel} disabled={saving}>Cancel</button>
          <button type="submit" className={buttonClassName({ variant: 'primary' })} disabled={saving}>
            {saving ? 'Saving…' : 'Change Password'}
          </button>
        </div>
      </form>
    );
  }

  return (
    <form onSubmit={onSubmit} noValidate>
      <div className="field">
        <label htmlFor="cp-current">Current password</label>
        <input id="cp-current" name="currentPassword" type="password" autoComplete="current-password" value={form.currentPassword} onChange={update('currentPassword')} required />
      </div>
      <div className="field">
        <label htmlFor="cp-new">New password</label>
        <input id="cp-new" name="newPassword" type="password" autoComplete="new-password" value={form.newPassword} onChange={update('newPassword')} required />
      </div>
      <div className="field">
        <label htmlFor="cp-confirm">Confirm new password</label>
        <input id="cp-confirm" name="confirmPassword" type="password" autoComplete="new-password" value={form.confirmPassword} onChange={update('confirmPassword')} required />
      </div>

      <button className={`btn${saving ? ' loading' : ''}`} type="submit" disabled={saving}>
        {saving ? 'Saving…' : 'Save password'}
      </button>
      {error ? <div className="msg err" role="alert">{error}</div> : null}
    </form>
  );
}

function SelfChangePasswordModal({ onClose, onChanged }) {
  return (
    <ModalOverlay
      size="sm"
      title="Change password"
      description="Update the password for your own account."
      onClose={onClose}
    >
      <ChangePasswordForm variant="modal" onCancel={onClose} onSuccess={onChanged} />
    </ModalOverlay>
  );
}

function ResetPasswordResultModal({ username, password, onClose }) {
  const [copied, setCopied] = useState(false);

  function copyPassword() {
    if (!navigator.clipboard?.writeText) return;
    navigator.clipboard.writeText(password).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }).catch(() => {});
  }

  return (
    <ModalOverlay
      size="sm"
      title="Temporary password"
      onClose={onClose}
      footer={(
        <button type="button" className={buttonClassName({ variant: 'primary' })} onClick={onClose}>Close</button>
      )}
    >
      <p style={{ margin: '0 0 14px', fontSize: 13, color: '#94a3b8', lineHeight: 1.5 }}>
        Temporary password for <strong style={{ color: '#e2e8f0' }}>{username}</strong>:
      </p>
      <div style={{ display: 'flex', gap: 8, alignItems: 'stretch', marginBottom: 12 }}>
        <code
          style={{
            flex: 1,
            padding: '10px 12px',
            borderRadius: 8,
            border: '1px solid #334155',
            background: '#020617',
            color: '#f1f5f9',
            fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace",
            fontSize: 15,
            letterSpacing: '0.04em',
            wordBreak: 'break-all',
            userSelect: 'all'
          }}
        >
          {password}
        </code>
        <button type="button" className={buttonClassName({ variant: 'primary' })} style={{ whiteSpace: 'nowrap' }} onClick={copyPassword}>
          {copied ? 'Copied' : 'Copy Password'}
        </button>
      </div>
      <div style={{ padding: '8px 10px', borderRadius: 8, border: '1px solid #b45309', color: '#fcd34d', background: 'rgba(180,83,9,0.15)', fontSize: 12.5, lineHeight: 1.45 }}>
        This password will only be shown once. Copy it before closing this dialog.
      </div>
    </ModalOverlay>
  );
}


function SuppressionExpirationFields({ ui, preset, setPreset, customDate, setCustomDate, disabled = false }) {
  return (
    <div style={{ marginTop: 12 }}>
      <span style={ui.label}>Expiration</span>
      <div style={{ display: 'grid', gap: 8, marginTop: 6 }}>
        {[
          { id: 'never', label: 'Never' },
          { id: '7d', label: '7 days' },
          { id: '30d', label: '30 days' },
          { id: 'custom', label: 'Custom date' }
        ].map((opt) => (
          <label key={opt.id} style={ui.checkLabel}>
            <input type="radio" name="suppression-expiration" value={opt.id} checked={preset === opt.id} onChange={() => setPreset(opt.id)} disabled={disabled} />
            {opt.label}
          </label>
        ))}
      </div>
      {preset === 'custom' ? (
        <input type="datetime-local" value={customDate} onChange={(e) => setCustomDate(e.target.value)} disabled={disabled} style={{ ...ui.input, marginTop: 8 }} />
      ) : null}
    </div>
  );
}

function suppressionIdentityScopeBadgeStyle(kind) {
  if (kind === 'file') {
    return {
      display: 'inline-block',
      padding: '2px 8px',
      borderRadius: 999,
      fontSize: 11,
      fontWeight: 600,
      color: '#93c5fd',
      background: 'rgba(30,58,138,0.35)',
      border: '1px solid #1d4ed8',
      whiteSpace: 'nowrap'
    };
  }
  return {
    display: 'inline-block',
    padding: '2px 8px',
    borderRadius: 999,
    fontSize: 11,
    fontWeight: 600,
    color: '#cbd5e1',
    background: 'rgba(51,65,85,0.45)',
    border: '1px solid #475569',
    whiteSpace: 'nowrap'
  };
}

function SuppressionCoveredHashesList({ hashes, ui }) {
  const list = Array.isArray(hashes) ? hashes : [];
  if (!list.length) return <div style={{ color: '#64748b', fontSize: 12 }}>No covered hashes</div>;
  return (
    <div style={{ display: 'grid', gap: 6 }}>
      {list.map((h) => {
        const type = String(h.hash_type || h.ioc_type || '').toLowerCase();
        const value = String(h.value || h.normalized_hash_value || '');
        return (
          <div
            key={`${type}:${value}`}
            style={{
              display: 'grid',
              gridTemplateColumns: '64px 1fr auto',
              gap: 8,
              alignItems: 'start',
              fontSize: 12,
              color: '#e2e8f0'
            }}
          >
            <span style={{ color: '#94a3b8', textTransform: 'uppercase', fontWeight: 600 }}>{type || '—'}</span>
            <code style={{ ...ui.code, margin: 0, padding: '4px 6px', overflowWrap: 'anywhere', wordBreak: 'break-all', whiteSpace: 'normal' }}>{value}</code>
            <button
              type="button"
              style={{ ...ui.linkBtn, fontSize: 11 }}
              onClick={() => {
                if (navigator?.clipboard?.writeText) {
                  navigator.clipboard.writeText(value).catch(() => {});
                }
              }}
            >
              Copy
            </button>
          </div>
        );
      })}
    </div>
  );
}

function IOCSuppressionsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { isAdmin } = useSession();
  const requestRequiredReason = useReasonPrompt();
  const ui = PUBLISHED_FEEDS_UI;

  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [stats, setStats] = useState({ active: 0, disabled: 0, expired: 0, total: 0 });
  const [page, setPage] = useState(Math.max(1, Number(searchParams.get('page') || 1)));
  const [pageSize] = useState(25);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [searchInput, setSearchInput] = useState(String(searchParams.get('search') || ''));
  const [search, setSearch] = useState(String(searchParams.get('search') || ''));
  const [iocType, setIocType] = useState(String(searchParams.get('ioc_type') || 'all'));
  const initialStatus = String(searchParams.get('status') || 'all');
  const [statusFilter, setStatusFilter] = useState(initialStatus === 'inactive' ? 'disabled' : initialStatus);
  const [createdBy, setCreatedBy] = useState(String(searchParams.get('created_by') || ''));
  const [expandedIds, setExpandedIds] = useState(() => new Set());
  const [showAdd, setShowAdd] = useState(false);
  const [addValue, setAddValue] = useState('');
  const [addType, setAddType] = useState('auto');
  const [addTypeTouched, setAddTypeTouched] = useState(false);
  const [addHashScope, setAddHashScope] = useState('exact');
  const [addIdentityPreview, setAddIdentityPreview] = useState(null);
  const [addIdentityLoading, setAddIdentityLoading] = useState(false);
  const [addReason, setAddReason] = useState('');
  const [addPreset, setAddPreset] = useState('never');
  const [addCustomDate, setAddCustomDate] = useState('');
  const [addSaving, setAddSaving] = useState(false);
  const [addError, setAddError] = useState('');
  const [editItem, setEditItem] = useState(null);
  const [editReason, setEditReason] = useState('');
  const [editEnabled, setEditEnabled] = useState(true);
  const [editPreset, setEditPreset] = useState('never');
  const [editCustomDate, setEditCustomDate] = useState('');
  const [editSaving, setEditSaving] = useState(false);
  const [editError, setEditError] = useState('');
  const [deleteItem, setDeleteItem] = useState(null);
  const [deleteSaving, setDeleteSaving] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [toast, setToast] = useState('');

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  const resolvedAddType = (addTypeTouched && addType && addType !== 'auto')
    ? addType
    : (detectSuppressionTypeUI(addValue) || '');
  const addIsHashType = ['md5', 'sha1', 'sha256'].includes(String(resolvedAddType).toLowerCase());
  const addCanChooseFileScope = Boolean(addIsHashType && addIdentityPreview?.resolvable);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page, pageSize, sort: 'created_at_desc' };
      if (search) params.search = search;
      if (iocType && iocType !== 'all') params.ioc_type = iocType;
      if (createdBy.trim()) params.created_by = createdBy.trim();
      if (statusFilter && statusFilter !== 'all') {
        params.status = statusFilter === 'inactive' ? 'disabled' : statusFilter;
      }
      const { data } = await api.get('/ioc-suppressions', { params });
      const loaded = Array.isArray(data?.items) ? data.items : [];
      const nextTotal = Number(data?.total || 0);
      setItems(loaded);
      setTotal(nextTotal);
      setStats({
        active: Number(data?.stats?.active || 0),
        disabled: Number(data?.stats?.disabled || 0),
        expired: Number(data?.stats?.expired || 0),
        total: Number(data?.stats?.total || 0)
      });
      const nextTotalPages = Math.max(1, Math.ceil(nextTotal / pageSize));
      if (page > nextTotalPages) setPage(nextTotalPages);
    } catch (err) {
      setItems([]);
      setTotal(0);
      setStats({ active: 0, disabled: 0, expired: 0, total: 0 });
      setError(apiErrorMessage(err, 'Failed to load suppressions'));
    } finally {
      setLoading(false);
    }
  }, [page, pageSize, search, iocType, statusFilter, createdBy]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  useEffect(() => {
    const next = new URLSearchParams();
    if (search) next.set('search', search);
    if (page > 1) next.set('page', String(page));
    if (iocType !== 'all') next.set('ioc_type', iocType);
    if (statusFilter !== 'all') next.set('status', statusFilter);
    if (createdBy.trim()) next.set('created_by', createdBy.trim());
    setSearchParams(next, { replace: true });
  }, [search, page, iocType, statusFilter, createdBy, setSearchParams]);

  useEffect(() => {
    if (!toast) return undefined;
    const t = setTimeout(() => setToast(''), 3500);
    return () => clearTimeout(t);
  }, [toast]);

  useEffect(() => {
    if (!showAdd || !addIsHashType) {
      setAddIdentityPreview(null);
      setAddIdentityLoading(false);
      return undefined;
    }
    const value = String(addValue || '').trim();
    const type = String(resolvedAddType || '').trim().toLowerCase();
    if (!value || !type) {
      setAddIdentityPreview(null);
      return undefined;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      setAddIdentityLoading(true);
      api.get('/ioc-suppressions/hash-identity-preview', { params: { ioc_type: type, ioc_value: value } })
        .then(({ data }) => {
          if (cancelled) return;
          setAddIdentityPreview(data || { resolvable: false });
          if (data?.resolvable) setAddHashScope((prev) => (prev === 'file' || prev === 'exact' ? prev : 'exact'));
        })
        .catch(() => {
          if (!cancelled) setAddIdentityPreview({ resolvable: false });
        })
        .finally(() => {
          if (!cancelled) setAddIdentityLoading(false);
        });
    }, 280);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [showAdd, addIsHashType, addValue, resolvedAddType]);

  function applyFilters() {
    setPage(1);
    setSearch(searchInput.trim());
  }

  function toggleExpanded(id) {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function resetAddForm() {
    setAddValue('');
    setAddType('auto');
    setAddTypeTouched(false);
    setAddHashScope('exact');
    setAddIdentityPreview(null);
    setAddReason('');
    setAddPreset('never');
    setAddCustomDate('');
    setAddError('');
  }

  async function submitAdd() {
    if (addSaving) return;
    const value = String(addValue || '').trim();
    const reason = String(addReason || '').trim();
    if (!value) { setAddError('IOC value is required'); return; }
    if (reason.length < 3) { setAddError('Reason is required (min 3 characters)'); return; }
    const body = { ioc_value: value, reason };
    if (addTypeTouched && addType && addType !== 'auto') body.ioc_type = addType;
    const expiresAt = expiresAtFromPreset(addPreset, addCustomDate);
    if (expiresAt) body.expires_at = expiresAt;
    if (addCanChooseFileScope) body.hash_scope = addHashScope === 'file' ? 'file' : 'exact';
    else if (addIsHashType) body.hash_scope = 'exact';
    setAddSaving(true);
    setAddError('');
    try {
      await api.post('/ioc-suppressions', body);
      setShowAdd(false);
      resetAddForm();
      setToast('Suppression created');
      setPage(1);
      await load();
    } catch (err) {
      const msg = apiErrorMessage(err, 'Failed to create suppression');
      setAddError(msg.includes('Forbidden') ? 'You do not have permission to create suppressions' : msg);
    } finally {
      setAddSaving(false);
    }
  }

  function openEdit(item) {
    setEditItem(item);
    setEditReason(String(item?.reason || ''));
    setEditEnabled(item?.active !== false);
    setEditError('');
    if (!item?.expires_at) {
      setEditPreset('never');
      setEditCustomDate('');
    } else {
      setEditPreset('custom');
      setEditCustomDate(utcIsoToSystemLocalInput(item.expires_at));
    }
  }

  async function saveEdit() {
    if (!editItem?.id || editSaving) return;
    const reason = String(editReason || '').trim();
    if (!reason) {
      setEditError('Reason is required');
      return;
    }
    setEditSaving(true);
    setEditError('');
    try {
      await api.patch(`/ioc-suppressions/${editItem.id}`, {
        reason,
        expires_at: expiresAtFromPreset(editPreset, editCustomDate),
        active: Boolean(editEnabled)
      });
      setEditItem(null);
      setToast('Suppression updated');
      await load();
    } catch (err) {
      const msg = apiErrorMessage(err, 'Suppression failed');
      setEditError(msg.includes('Forbidden') ? 'You do not have permission to modify suppressions' : msg);
    } finally {
      setEditSaving(false);
    }
  }

  async function confirmDelete() {
    if (!deleteItem?.id || deleteSaving) return;
    const reason = await requestRequiredReason('Delete IOC suppression');
    if (!reason) return;
    setDeleteSaving(true);
    setDeleteError('');
    try {
      await api.delete(`/ioc-suppressions/${deleteItem.id}`, { data: { reason } });
      setDeleteItem(null);
      setToast('Suppression deleted');
      await load();
    } catch (err) {
      const msg = apiErrorMessage(err, 'Suppression failed');
      setDeleteError(msg.includes('Forbidden') ? 'You do not have permission to modify suppressions' : msg);
    } finally {
      setDeleteSaving(false);
    }
  }

  async function resolveIocDetailsUrl(item) {
    const iocValue = String(item?.ioc_value || '').trim();
    try {
      await navigateToIocDetailsFromSuppression(item, navigate);
    } catch (err) {
      console.warn('[ioc-suppressions] View IOC failed', { item, detail: err?.message || err });
      setToast(`Could not resolve IOC details for ${iocValue || 'this IOC'}`);
    }
  }

  return (
    <AppShell>
      <section className="published-feeds-page" style={ui.section}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h2 style={ui.pageTitle}>IOC Suppressions</h2>
          </div>
          {isAdmin ? (
            <button type="button" style={ui.btnPrimary} onClick={() => { resetAddForm(); setShowAdd(true); }}>Add Suppression</button>
          ) : null}
        </div>

        {!isAdmin ? (
          <div style={{ ...ui.banner, borderColor: '#475569', background: 'rgba(100,116,139,0.15)', color: '#cbd5e1', marginBottom: 16 }}>
            Readonly users can view suppression status but cannot modify it.
          </div>
        ) : null}

        {toast ? <div style={{ ...ui.banner, marginBottom: 12 }}>{toast}</div> : null}
        {error ? <div style={{ marginBottom: 12, padding: 12, borderRadius: 8, border: '1px solid #7f1d1d', background: 'rgba(127,29,29,0.25)', color: '#fca5a5' }}>{error}</div> : null}

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(120px, 1fr))', gap: 10, marginBottom: 16 }}>
          {[
            ['Active', stats.active],
            ['Disabled', stats.disabled],
            ['Expired', stats.expired],
            ['Total', stats.total]
          ].map(([label, val]) => (
            <div key={label} style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#0f172a' }}>
              <div style={{ fontSize: 12, color: '#94a3b8' }}>{label}</div>
              <div style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0' }}>{val}</div>
            </div>
          ))}
        </div>
        <div style={{ marginTop: -8, marginBottom: 16, fontSize: 12, color: '#64748b' }}>
          Counters are logical suppression records (one file-level row covering multiple hashes counts as 1).
        </div>

        <div style={{ ...ui.formPanel, marginBottom: 16 }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 12 }}>
            <div>
              <span style={ui.label}>Search IOC</span>
              <input value={searchInput} onChange={(e) => setSearchInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && applyFilters()} placeholder="IOC value, covered hash, or reason" style={ui.input} />
            </div>
            <div>
              <span style={ui.label}>IOC Type</span>
              <select value={iocType} onChange={(e) => { setIocType(e.target.value); setPage(1); }} style={ui.select}>
                <option value="all">All</option>
                {SUPPRESSION_IOC_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
            <div>
              <span style={ui.label}>Status</span>
              <select value={statusFilter} onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }} style={ui.select}>
                <option value="all">All</option>
                <option value="active">Active</option>
                <option value="disabled">Disabled</option>
                <option value="expired">Expired</option>
              </select>
            </div>
            <div>
              <span style={ui.label}>Created by</span>
              <input value={createdBy} onChange={(e) => setCreatedBy(e.target.value)} placeholder="Optional" style={ui.input} />
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
            <button type="button" style={ui.btnPrimary} onClick={applyFilters}>Apply filters</button>
            <button type="button" style={ui.btn} onClick={() => { setSearchInput(''); setSearch(''); setIocType('all'); setStatusFilter('all'); setCreatedBy(''); setPage(1); }}>Reset</button>
          </div>
          <div style={{ marginTop: 8, fontSize: 12, color: '#64748b' }}>Summary cards show global totals for the current search/type filters.</div>
        </div>

        {loading ? <div style={{ color: '#94a3b8', marginBottom: 12 }}>Loading suppressions…</div> : null}
        {!loading && !items.length ? (
          <div style={{ padding: 16, border: '1px solid #334155', borderRadius: 10, background: '#0f172a', color: '#94a3b8' }}>
            <div style={{ fontWeight: 600, color: '#e2e8f0', marginBottom: 6 }}>No IOC suppressions yet.</div>
            False positives marked from IOC Details will appear here.
          </div>
        ) : null}

        {items.length ? (
          <div style={{ overflowX: 'auto', border: '1px solid #334155', borderRadius: 10 }}>
            <table className="ioc-table published-feeds-table" width="100%" style={{ borderCollapse: 'collapse', minWidth: 960, tableLayout: 'fixed' }}>
              <thead style={ui.thead}>
                <tr>
                  {['IOC', 'Scope', 'Covered', 'Reason', 'Created by', 'Created at', 'Expires', 'Status', 'Actions'].map((h) => (
                    <th key={h} style={ui.th}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {items.map((item) => {
                  const scopeKind = item?.suppression_scope?.kind || (item.file_artifact_id ? 'file' : 'exact');
                  const scopeLabel = item?.suppression_scope?.label
                    || (scopeKind === 'file' ? 'File' : (['md5', 'sha1', 'sha256'].includes(String(item.ioc_type || '').toLowerCase()) ? 'Exact hash' : 'Exact observable'));
                  const covered = Array.isArray(item.covered_hashes) ? item.covered_hashes : [];
                  const coveredCount = Number(item.covered_hash_count ?? covered.length ?? 0);
                  const expanded = expandedIds.has(item.id);
                  const canExpand = scopeKind === 'file' || coveredCount > 1 || (scopeKind === 'exact' && ['md5', 'sha1', 'sha256'].includes(String(item.ioc_type || '').toLowerCase()));
                  return (
                    <Fragment key={item.id}>
                      <tr style={ui.tr}>
                        <td style={{ ...ui.td, maxWidth: 200, overflowWrap: 'anywhere', wordBreak: 'break-all' }}>
                          <div style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace', fontSize: 12 }}>{item.ioc_value}</div>
                          <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>{item.ioc_type}</div>
                        </td>
                        <td style={ui.td}>
                          <span style={suppressionIdentityScopeBadgeStyle(scopeKind)}>{scopeLabel}</span>
                        </td>
                        <td style={ui.td}>
                          {canExpand ? (
                            <button
                              type="button"
                              style={ui.linkBtn}
                              onClick={() => toggleExpanded(item.id)}
                              aria-expanded={expanded}
                            >
                              {coveredCount} hash{coveredCount === 1 ? '' : 'es'}{expanded ? ' ▴' : ' ▾'}
                            </button>
                          ) : (
                            <span style={{ color: '#94a3b8', fontSize: 12 }}>—</span>
                          )}
                        </td>
                        <td style={{ ...ui.td, maxWidth: 220, overflowWrap: 'anywhere' }}>{item.reason}</td>
                        <td style={ui.td}>{item.created_by || '—'}</td>
                        <td style={ui.td}>{formatUserDateTime(item.created_at)}</td>
                        <td style={ui.td}>{item.expires_at ? formatUserDateTime(item.expires_at) : 'Never'}</td>
                        <td style={ui.td}><span style={suppressionStatusBadgeStyle(item.status)}>{formatSuppressionStatusLabel(item.status)}</span></td>
                        <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>
                          <button type="button" style={ui.linkBtn} onClick={() => resolveIocDetailsUrl(item).catch(() => {})}>View IOC</button>
                          {isAdmin ? (
                            <>
                              {' · '}
                              <button type="button" style={ui.linkBtn} onClick={() => openEdit(item)}>Edit</button>
                              {' · '}
                              <button
                                type="button"
                                style={ui.linkBtn}
                                onClick={() => { setDeleteItem(item); setDeleteError(''); }}
                              >
                                Delete
                              </button>
                            </>
                          ) : null}
                        </td>
                      </tr>
                      {expanded ? (
                        <tr style={{ ...ui.tr, background: '#0b1220' }}>
                          <td colSpan={9} style={{ ...ui.td, paddingTop: 8, paddingBottom: 12 }}>
                            <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 8 }}>
                              {scopeKind === 'file'
                                ? 'Verified hashes covered by this file-level suppression (from canonical file identity):'
                                : 'Effective coverage for this exact-hash suppression:'}
                            </div>
                            <SuppressionCoveredHashesList hashes={covered} ui={ui} />
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : null}

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 14 }}>
          <div style={{ color: '#94a3b8', fontSize: 13 }}>Page {page} / {totalPages} · {total} total</div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" style={ui.btn} disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
            <button type="button" style={ui.btn} disabled={page >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))}>Next</button>
          </div>
        </div>
      </section>

      {showAdd ? (
        <ModalOverlay onClose={() => !addSaving && setShowAdd(false)}>
          <h3 style={{ marginTop: 0, color: '#f1f5f9' }}>Add suppression</h3>
          <p style={ui.modalSub}>Creates an active global suppression. The IOC does not need to exist yet — if a feed imports it later, it stays effectively Suppressed / False Positive.</p>
          <div style={{ display: 'grid', gap: 12 }}>
            <div>
              <span style={ui.label}>IOC Value <span style={{ color: '#f87171' }}>*</span></span>
              <input
                value={addValue}
                onChange={(e) => setAddValue(e.target.value)}
                placeholder="e.g. 1.1.1.1, evil.com, https://bad/x, or a hash"
                style={ui.input}
                disabled={addSaving}
                autoFocus
              />
            </div>
            <div>
              <span style={ui.label}>IOC Type</span>
              <select
                value={addType}
                onChange={(e) => { setAddType(e.target.value); setAddTypeTouched(e.target.value !== 'auto'); }}
                style={ui.select}
                disabled={addSaving}
              >
                <option value="auto">Auto-detect{(() => { const d = detectSuppressionTypeUI(addValue); return d ? ` (${d})` : ''; })()}</option>
                {SUPPRESSION_IOC_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
            {addIsHashType ? (
              <div>
                <span style={ui.label}>Hash suppression scope</span>
                {addIdentityLoading ? (
                  <div style={{ fontSize: 12, color: '#94a3b8' }}>Checking canonical file identity…</div>
                ) : addCanChooseFileScope ? (
                  <div style={{ display: 'grid', gap: 8, marginTop: 6 }}>
                    <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', color: '#e2e8f0', fontSize: 13 }}>
                      <input type="radio" name="add-hash-scope" checked={addHashScope === 'file'} onChange={() => setAddHashScope('file')} disabled={addSaving} />
                      <span>
                        <strong>Entire file</strong> — suppress all {Number(addIdentityPreview.known_hash_count || 0)} verified known hashes for this canonical file.
                      </span>
                    </label>
                    <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', color: '#e2e8f0', fontSize: 13 }}>
                      <input type="radio" name="add-hash-scope" checked={addHashScope === 'exact'} onChange={() => setAddHashScope('exact')} disabled={addSaving} />
                      <span>
                        <strong>This hash only</strong> — suppress only the entered {resolvedAddType.toUpperCase()}.
                      </span>
                    </label>
                    <div style={{ fontSize: 11, color: '#64748b' }}>Default is this hash only. File scope is never applied unless you select it.</div>
                  </div>
                ) : (
                  <div style={{ marginTop: 6, fontSize: 12, color: '#94a3b8' }}>
                    No verified canonical file identity found — this will be an exact-hash suppression only.
                  </div>
                )}
              </div>
            ) : null}
            <div>
              <span style={ui.label}>Reason <span style={{ color: '#f87171' }}>*</span></span>
              <textarea value={addReason} onChange={(e) => setAddReason(e.target.value)} style={ui.textarea} disabled={addSaving} maxLength={500} placeholder="Why is this a false positive?" />
            </div>
            <SuppressionExpirationFields ui={ui} preset={addPreset} setPreset={setAddPreset} customDate={addCustomDate} setCustomDate={setAddCustomDate} disabled={addSaving} />
            <div>
              <span style={ui.label}>Status</span>
              <input readOnly value="Active" style={ui.input} />
            </div>
            {addError ? <div style={{ color: '#fca5a5', fontSize: 13 }}>{addError}</div> : null}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button type="button" style={ui.btn} onClick={() => { setShowAdd(false); resetAddForm(); }} disabled={addSaving}>Cancel</button>
              <button type="button" style={ui.btnPrimary} onClick={() => submitAdd().catch(() => {})} disabled={addSaving}>{addSaving ? 'Creating…' : 'Create suppression'}</button>
            </div>
          </div>
        </ModalOverlay>
      ) : null}

      {editItem ? (
        <ModalOverlay onClose={() => !editSaving && setEditItem(null)}>
          <h3 style={{ marginTop: 0, color: '#f1f5f9' }}>Edit suppression</h3>
          <div style={{ display: 'grid', gap: 12 }}>
            <div><span style={ui.label}>IOC</span><input readOnly value={editItem.ioc_value} style={ui.input} /></div>
            <div><span style={ui.label}>Type</span><input readOnly value={editItem.ioc_type} style={ui.input} /></div>
            <div>
              <span style={ui.label}>Scope</span>
              <input
                readOnly
                value={editItem?.suppression_scope?.label || (editItem.file_artifact_id ? 'File' : 'Exact')}
                style={ui.input}
              />
              {editItem?.suppression_scope?.kind === 'file' || editItem.file_artifact_id ? (
                <div style={{ marginTop: 8 }}>
                  <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 6 }}>
                    Covered hashes ({Number(editItem.covered_hash_count || (editItem.covered_hashes || []).length || 0)})
                  </div>
                  <SuppressionCoveredHashesList hashes={editItem.covered_hashes} ui={ui} />
                </div>
              ) : null}
            </div>
            <div>
              <span style={ui.label}>Reason</span>
              <textarea value={editReason} onChange={(e) => setEditReason(e.target.value)} style={ui.textarea} disabled={!isAdmin || editSaving} />
            </div>
            <SuppressionExpirationFields ui={ui} preset={editPreset} setPreset={setEditPreset} customDate={editCustomDate} setCustomDate={setEditCustomDate} disabled={!isAdmin || editSaving} />
            <div>
              <span style={ui.label}>Status</span>
              <select
                value={editEnabled ? 'enabled' : 'disabled'}
                onChange={(e) => setEditEnabled(e.target.value === 'enabled')}
                style={ui.select}
                disabled={!isAdmin || editSaving}
              >
                <option value="enabled">Enabled</option>
                <option value="disabled">Disabled</option>
              </select>
              <div style={{ marginTop: 6, fontSize: 12, color: '#64748b' }}>
                {editItem.file_artifact_id
                  ? 'Disable/enable applies to this entire file-level suppression.'
                  : 'Disable/enable applies only to this exact suppression.'}
                {' '}Enabled with a past expiration date shows as Expired until you extend expiration.
              </div>
            </div>
            {editError ? <div style={{ color: '#fca5a5', fontSize: 13 }}>{editError}</div> : null}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button type="button" style={ui.btn} onClick={() => setEditItem(null)} disabled={editSaving}>Cancel</button>
              <button type="button" style={ui.btnPrimary} onClick={() => saveEdit().catch(() => {})} disabled={!isAdmin || editSaving}>{editSaving ? 'Saving…' : 'Save changes'}</button>
            </div>
          </div>
        </ModalOverlay>
      ) : null}

      {deleteItem ? (
        <ModalOverlay onClose={() => !deleteSaving && setDeleteItem(null)}>
          <h3 style={{ marginTop: 0, color: '#f1f5f9' }}>Delete suppression</h3>
          <p style={ui.modalSub}>
            {deleteItem.file_artifact_id
              ? 'Permanently delete this file-level suppression? All covered hashes from this logical row stop being suppressed by it (other overlapping suppressions are left alone).'
              : 'Permanently delete this exact suppression? Other suppressions that still cover the same file are left alone.'}
          </p>
          <div style={{ ...ui.code, marginBottom: 12, overflowWrap: 'anywhere', wordBreak: 'break-all' }}>
            {deleteItem.ioc_value} ({deleteItem.ioc_type})
            {' · '}
            {deleteItem?.suppression_scope?.label || (deleteItem.file_artifact_id ? 'File' : 'Exact')}
          </div>
          {deleteError ? <div style={{ color: '#fca5a5', fontSize: 13, marginBottom: 10 }}>{deleteError}</div> : null}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" style={ui.btn} onClick={() => setDeleteItem(null)} disabled={deleteSaving}>Cancel</button>
            <button type="button" style={ui.btn} onClick={() => confirmDelete().catch(() => {})} disabled={!isAdmin || deleteSaving}>{deleteSaving ? 'Deleting…' : 'Delete suppression'}</button>
          </div>
        </ModalOverlay>
      ) : null}
    </AppShell>
  );
}

function ActionCenterPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const highlightedTaskId = actionCenterTaskIdFromSearch(searchParams);
  const { canWrite } = useSession();
  const ui = PUBLISHED_FEEDS_UI;
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [actionBusyId, setActionBusyId] = useState('');
  const [nowTick, setNowTick] = useState(Date.now());
  const mountedRef = useRef(true);
  const highlightedRowRef = useRef(null);

  const totalPages = Math.max(1, Math.ceil(total / ACTION_CENTER_PAGE_SIZE));

  const load = useCallback(async ({ silent, page: pageOverride, status: statusOverride } = {}) => {
    if (!silent) setLoading(true);
    if (!silent) setError('');
    try {
      const params = buildActionCenterListParams({
        page: pageOverride ?? page,
        pageSize: ACTION_CENTER_PAGE_SIZE,
        status: statusOverride ?? statusFilter
      });
      // Action Center is the single home for async jobs: fetch both task types for this
      // page/status and merge them by created_at. (Cross-source pagination is approximate on
      // deep pages — each source paginates independently — which is acceptable for a
      // recent-activity view; totals are summed.)
      const [exportRes, deepRes, bulkRes] = await Promise.all([
        api.get('/iocs/search-exports', { params }),
        api.get('/iocs/deep-searches', { params }).catch(() => ({ data: { items: [], total: 0 } })),
        api.get('/iocs/bulk/query-jobs', { params }).catch(() => ({ data: { items: [], total: 0 } }))
      ]);
      if (!mountedRef.current) return;
      const merged = mergeActionCenterItems(
        Array.isArray(exportRes.data?.items) ? exportRes.data.items : [],
        Array.isArray(deepRes.data?.items) ? deepRes.data.items : [],
        Array.isArray(bulkRes.data?.items) ? bulkRes.data.items : []
      );
      setItems(merged);
      setTotal(
        Number(exportRes.data?.total || 0)
        + Number(deepRes.data?.total || 0)
        + Number(bulkRes.data?.total || 0)
      );
    } catch (err) {
      if (!mountedRef.current) return;
      if (!silent) {
        setItems([]);
        setTotal(0);
        setError(apiErrorMessage(err, 'Failed to load Action Center tasks'));
      }
    } finally {
      if (mountedRef.current && !silent) setLoading(false);
    }
  }, [page, statusFilter]);

  useEffect(() => {
    mountedRef.current = true;
    load().catch(() => {});
    return () => {
      mountedRef.current = false;
    };
  }, [load]);

  // Controlled polling while this page is mounted; clears on unmount.
  useEffect(() => {
    const intervalMs = actionCenterPollIntervalMs(items);
    const timer = setInterval(() => {
      load({ silent: true }).catch(() => {});
      setNowTick(Date.now());
    }, intervalMs);
    return () => clearInterval(timer);
  }, [items, load]);

  // When opened via /action-center?task=<id> (e.g. Deep Search "View in Action Center"),
  // scroll the matching row into view once it is present.
  useEffect(() => {
    if (!highlightedTaskId || loading) return;
    const el = highlightedRowRef.current;
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }
  }, [highlightedTaskId, loading, items]);

  async function cancelTask(id) {
    setActionBusyId(id);
    try {
      await api.post(`/iocs/search-exports/${id}/cancel`);
      await load({ silent: true });
    } catch (err) {
      setError(apiErrorMessage(err, 'Failed to cancel export'));
    } finally {
      setActionBusyId('');
    }
  }

  async function retryTask(id) {
    setActionBusyId(id);
    try {
      await api.post(`/iocs/search-exports/${id}/retry`);
      setStatusFilter('all');
      setPage(1);
      await load({ silent: true, page: 1, status: 'all' });
    } catch (err) {
      setError(apiErrorMessage(err, 'Failed to retry export'));
    } finally {
      setActionBusyId('');
    }
  }

  async function createAgain(id) {
    setActionBusyId(id);
    try {
      await api.post(`/iocs/search-exports/${id}/create-again`);
      setStatusFilter('all');
      setPage(1);
      await load({ silent: true, page: 1, status: 'all' });
    } catch (err) {
      setError(apiErrorMessage(err, 'Failed to recreate export'));
    } finally {
      setActionBusyId('');
    }
  }

  // Deep-search actions hit the /iocs/deep-searches endpoints.
  async function cancelDeepSearch(id) {
    setActionBusyId(id);
    try {
      await api.post(`/iocs/deep-searches/${id}/cancel`);
      await load({ silent: true });
    } catch (err) {
      setError(apiErrorMessage(err, 'Failed to cancel deep search'));
    } finally {
      setActionBusyId('');
    }
  }

  async function runDeepSearchAgain(id) {
    setActionBusyId(id);
    try {
      await api.post(`/iocs/deep-searches/${id}/create-again`);
      setStatusFilter('all');
      setPage(1);
      await load({ silent: true, page: 1, status: 'all' });
    } catch (err) {
      setError(apiErrorMessage(err, 'Failed to recreate deep search'));
    } finally {
      setActionBusyId('');
    }
  }

  function renderDeepSearchActions(row, busy) {
    if (row.status === 'completed') {
      return (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <button type="button" style={ui.btn} onClick={() => navigate(deepSearchResultsPath(row.id))}>
            View Results
          </button>
        </div>
      );
    }
    if (row.status === 'queued' || row.status === 'running') {
      return (
        <button type="button" style={ui.btn} disabled={busy} onClick={() => cancelDeepSearch(row.id)}>
          {busy ? '…' : 'Cancel'}
        </button>
      );
    }
    if (row.status === 'failed' || row.status === 'expired' || row.status === 'cancelled') {
      if (!canWrite) return <span style={{ color: '#64748b' }}>—</span>;
      return (
        <button type="button" style={ui.btn} disabled={busy} onClick={() => runDeepSearchAgain(row.id)}>
          {busy ? '…' : 'Run again'}
        </button>
      );
    }
    return <span style={{ color: '#64748b' }}>—</span>;
  }

  function renderActions(row) {
    const busy = actionBusyId === row.id;
    if (row.task_type === 'ioc_deep_search') {
      return renderDeepSearchActions(row, busy);
    }
    if (row.task_type === 'ioc_bulk_query') {
      return <span style={{ color: '#64748b' }}>—</span>;
    }
    if (row.status === 'ready') {
      return (
        <a href={`/api/iocs/search-exports/${row.id}/download`} style={{ color: '#86efac', fontWeight: 600 }}>
          Download
        </a>
      );
    }
    if (row.status === 'queued' || row.status === 'processing') {
      return (
        <button type="button" style={ui.btn} disabled={busy} onClick={() => cancelTask(row.id)}>
          {busy ? '…' : 'Cancel'}
        </button>
      );
    }
    if (row.status === 'failed') {
      if (!canWrite) return <span style={{ color: '#64748b' }}>—</span>;
      return (
        <button type="button" style={ui.btn} disabled={busy} onClick={() => retryTask(row.id)}>
          {busy ? '…' : 'Retry'}
        </button>
      );
    }
    if (row.status === 'expired') {
      if (!canWrite) return <span style={{ color: '#64748b' }}>—</span>;
      return (
        <button type="button" style={ui.btn} disabled={busy} onClick={() => createAgain(row.id)}>
          {busy ? '…' : 'Create again'}
        </button>
      );
    }
    return <span style={{ color: '#64748b' }}>—</span>;
  }

  return (
    <AppShell>
      <section style={ui.section}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <h1 style={ui.pageTitle}>Action Center</h1>
            <p style={ui.pageSub}>Track asynchronous jobs such as IOC Deep Searches and Search exports.</p>
          </div>
          <button type="button" style={ui.btn} onClick={() => load().catch(() => {})} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 14 }}>
          {ACTION_CENTER_FILTERS.map((f) => {
            const active = statusFilter === f.key;
            return (
              <button
                key={f.key}
                type="button"
                onClick={() => { setStatusFilter(f.key); setPage(1); }}
                style={{
                  ...ui.btn,
                  ...(active ? { borderColor: '#2563eb', color: '#93c5fd', background: '#1e293b' } : {})
                }}
              >
                {f.label}
              </button>
            );
          })}
        </div>

        {error ? (
          <div style={{ ...ui.banner, marginTop: 12, borderColor: '#991b1b', color: '#fca5a5' }}>{error}</div>
        ) : null}

        <div style={{ marginTop: 16, overflowX: 'auto' }}>
          <table className="ioc-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th style={ui.th}>Task type</th>
                <th style={ui.th}>Query</th>
                <th style={ui.th}>Status</th>
                <th style={ui.th}>Created</th>
                <th style={ui.th}>Ready</th>
                <th style={ui.th}>Records / Matches</th>
                <th style={ui.th}>Size / Duration</th>
                <th style={ui.th}>Expiration</th>
                <th style={ui.th}>Action</th>
              </tr>
            </thead>
            <tbody>
              {loading && items.length === 0 ? (
                <tr><td colSpan={9} style={ui.td}>Loading…</td></tr>
              ) : !items.length ? (
                <tr>
                  <td colSpan={9} style={ui.td}>
                    No tasks yet. Start an IOC Search export from the IOC List page.
                    {' '}
                    <button type="button" style={ui.linkBtn} onClick={() => navigate('/ioc')}>Open IOC List</button>
                  </td>
                </tr>
              ) : items.map((row) => {
                const queryText = row.normalized_query || row.original_query || '';
                const isHighlighted = highlightedTaskId && String(row.id) === String(highlightedTaskId);
                return (
                  <tr
                    key={row.id}
                    ref={isHighlighted ? highlightedRowRef : null}
                    data-task-id={row.id}
                    data-highlighted={isHighlighted ? 'true' : undefined}
                    style={actionCenterTaskRowStyle(row.id, highlightedTaskId, ui.tr)}
                  >
                    <td style={ui.td}>{taskTypeLabel(row.task_type)}</td>
                    <td style={{ ...ui.td, maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={queryText}>
                      {truncateQuery(queryText, 80)}
                    </td>
                    <td style={ui.td}>
                      <span style={{
                        display: 'inline-block',
                        padding: '2px 8px',
                        borderRadius: 999,
                        fontSize: 12,
                        fontWeight: 600,
                        ...actionCenterStatusBadgeStyle(row.status)
                      }}
                      >
                        {formatActionCenterStatus(row)}
                      </span>
                      {row.status === 'failed' && row.failure_reason ? (
                        <div style={{ color: '#fca5a5', fontSize: 11, marginTop: 4, maxWidth: 220 }} title={row.failure_reason}>
                          {truncateQuery(row.failure_reason, 120)}
                        </div>
                      ) : null}
                    </td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>
                      {row.created_at ? formatUserDateTime(row.created_at) : '—'}
                    </td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>
                      {(row.ready_at || row.completed_at)
                        ? formatUserDateTime(row.ready_at || row.completed_at)
                        : '—'}
                    </td>
                    <td style={ui.td}>
                      {row.task_type === 'ioc_deep_search' || row.task_type === 'ioc_bulk_query'
                        ? (deepSearchMatchLabel({ ...row, task_type: 'ioc_deep_search' }) ?? (row.record_count == null ? '—' : Number(row.record_count).toLocaleString('en-US')))
                        : (row.record_count == null ? '—' : Number(row.record_count).toLocaleString('en-US'))}
                    </td>
                    <td style={ui.td}>
                      {row.task_type === 'ioc_deep_search'
                        ? deepSearchDurationLabel(row)
                        : row.task_type === 'ioc_bulk_query'
                          ? (row.failed ? `${Number(row.succeeded || 0).toLocaleString('en-US')} ok / ${Number(row.failed).toLocaleString('en-US')} failed` : formatActionCenterStatus(row) === 'Completed' ? `${Number(row.succeeded || 0).toLocaleString('en-US')} succeeded` : '—')
                          : formatFileSize(row.file_size)}
                    </td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }} title={row.expires_at || ''}>
                      {(row.status === 'ready' || row.status === 'completed')
                        ? formatExpiresIn(row.expires_at, nowTick)
                        : (row.status === 'expired' ? 'Expired' : '—')}
                    </td>
                    <td style={{ ...ui.td, whiteSpace: 'nowrap' }}>{renderActions(row)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 14, gap: 10, flexWrap: 'wrap' }}>
          <span style={{ color: '#94a3b8', fontSize: 13 }}>{total} total · page {page} / {totalPages}</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" style={ui.btn} disabled={page <= 1 || loading} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
            <button type="button" style={ui.btn} disabled={page >= totalPages || loading} onClick={() => setPage((p) => p + 1)}>Next</button>
          </div>
        </div>
      </section>
    </AppShell>
  );
}

// Personal Watchlist page. Reuses the enriched IOC-list item shape returned by
// GET /api/watchlist and the shared badge/date helpers so a saved IOC renders and
// navigates exactly like an IOC-list row. Clicking an IOC opens the same details
// experience; the star removes it from the watchlist.
function watchlistSourceLabel(row) {
  return row.display_source || (row.source_names && row.source_names[0]) || 'No active source';
}

function WatchlistPage() {
  const navigate = useNavigate();
  const feedback = useAppFeedback();
  const [items, setItems] = useState([]);
  const [pagination, setPagination] = useState({ page: 1, page_size: 25, total: 0, page_count: 1, mode: 'watchlist' });
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [reloadTick, setReloadTick] = useState(0);
  const [pendingIds, setPendingIds] = useState(() => new Set());

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    (async () => {
      try {
        const { data } = await api.get('/watchlist', { params: { page, page_size: pageSize } });
        if (cancelled) return;
        setItems(Array.isArray(data?.items) ? data.items : []);
        setPagination(data?.pagination || { page, page_size: pageSize, total: 0, page_count: 1, mode: 'watchlist' });
      } catch (err) {
        if (cancelled) return;
        setError(err);
        feedback.error(apiErrorMessage(err, 'Failed to load your watchlist.'));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, pageSize, reloadTick]);

  const removeFromWatchlist = async (r) => {
    const id = Number(r?.id);
    const publicId = r?.public_id;
    if (!Number.isInteger(id) || !publicId || pendingIds.has(id)) return;
    setPendingIds((prev) => { const next = new Set(prev); next.add(id); return next; });
    const prevItems = items;
    const remaining = items.filter((it) => Number(it.id) !== id);
    setItems(remaining); // optimistic removal
    try {
      await api.delete(`/ioc/${encodeURIComponent(publicId)}/watchlist`);
      const nextPage = watchlistPageAfterRemoval({ page, remainingOnPage: remaining.length });
      if (nextPage !== page) setPage(nextPage);
      else setReloadTick((t) => t + 1); // refresh totals / pull in the next item
    } catch (err) {
      setItems(prevItems); // rollback
      feedback.error(apiErrorMessage(err, watchlistToggleErrorMessage(false)));
    } finally {
      setPendingIds((prev) => { const next = new Set(prev); next.delete(id); return next; });
    }
  };

  const mode = watchlistViewMode({ loading, error, itemCount: items.length });
  const pageCount = pagination.page_count ?? pagination.total_pages ?? 1;

  return (
    <AppShell>
      <section className="watchlist-page" style={{ border: '1px solid #334155', borderRadius: 12, background: '#111827', padding: 16 }}>
        <h2 style={{ marginTop: 0, color: '#f1f5f9' }}>Watchlist</h2>

        {mode === 'loading' ? (
          <div style={{ padding: 24, color: '#94a3b8' }}>Loading…</div>
        ) : null}

        {mode === 'error' ? (
          <div style={{ padding: 16, border: '1px solid #7f1d1d', borderRadius: 10, background: 'rgba(127,29,29,0.15)', color: '#fca5a5' }}>
            {apiErrorMessage(error, 'Failed to load your watchlist.')}
            <div style={{ marginTop: 10 }}>
              <button type="button" className={buttonClassName({ variant: 'secondary' })} onClick={() => setReloadTick((t) => t + 1)}>Retry</button>
            </div>
          </div>
        ) : null}

        {mode === 'empty' ? (
          <EmptyState
            title={WATCHLIST_EMPTY.title}
            description={WATCHLIST_EMPTY.description}
            ctaLabel={WATCHLIST_EMPTY.ctaLabel}
            canWrite
            onCta={() => navigate('/ioc')}
          />
        ) : null}

        {mode === 'list' ? (
          <>
            <div style={{ overflowX: 'auto', border: '1px solid #334155', borderRadius: 10 }}>
              <table className="ioc-table ioc-list-table" width="100%" cellPadding="10" style={{ borderCollapse: 'collapse', minWidth: 900, background: '#0f172a', tableLayout: 'fixed', fontSize: 13, fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace" }}>
                <colgroup>
                  <col style={{ width: 44 }} />
                  <col style={{ width: 340 }} />
                  <col style={{ width: 120 }} />
                  <col style={{ width: 220 }} />
                  <col style={{ width: 110 }} />
                  <col style={{ width: 240 }} />
                  <col style={{ width: 120 }} />
                  <col style={{ width: 170 }} />
                </colgroup>
                <thead>
                  <tr style={{ textAlign: 'left', borderBottom: '1px solid #334155', background: '#1f2937' }}>
                    <th style={{ width: 44, textAlign: 'center', color: '#94a3b8' }} title="Watchlist" aria-label="Watchlist">★</th>
                    <th>IOC</th>
                    <th>IOC Type</th>
                    <th>Classifications</th>
                    <th>Status</th>
                    <th>Source</th>
                    <th>Confidence</th>
                    <th>{IOC_LIST_TIMESTAMP_PRESENTATION.label}</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((r) => {
                    const obs = r.observable || r.ip;
                    const classVisible = normalizeVisibleClassifications(r.threat_classifications);
                    const classExtra = classVisible.length - 1;
                    const classTitle = classVisible.length
                      ? classVisible.map((x) => x.label || formatThreatClassificationLabel(x.value)).join(', ')
                      : 'Unknown';
                    const confidence = (r.confidence_effective || (r.confidence_set && r.confidence_set[0])) || 'low';
                    const sourceLabel = watchlistSourceLabel(r);
                    return (
                      <tr key={`${r.observable_type}:${obs}`} style={{ borderBottom: '1px solid #334155' }}>
                        <td style={{ textAlign: 'center' }}>
                          <WatchlistStarButton
                            watchlisted
                            pending={pendingIds.has(Number(r.id))}
                            onToggle={() => removeFromWatchlist(r)}
                          />
                        </td>
                        <td title={obs} style={{ whiteSpace: 'normal', overflowWrap: 'anywhere', wordBreak: 'break-word', lineHeight: 1.35 }}>
                          <IocLink publicId={r.public_id}>{obs}</IocLink>
                        </td>
                        <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{r.observable_type || 'ip'}</td>
                        <td title={classTitle} style={{ whiteSpace: 'normal', overflowWrap: 'anywhere', lineHeight: 1.35, fontSize: 12 }}>
                          {classVisible.length === 0
                            ? <span style={{ color: '#94a3b8' }}>Unknown</span>
                            : (
                              <>
                                <span>{classVisible[0].label || formatThreatClassificationLabel(classVisible[0].value)}</span>
                                {classExtra > 0 ? (
                                  <span style={{ marginLeft: 5, fontSize: 10, padding: '1px 5px', borderRadius: 999, background: '#1e293b', border: '1px solid #334155', color: '#94a3b8', verticalAlign: 'middle', display: 'inline-block' }}>+{classExtra}</span>
                                ) : null}
                              </>
                            )}
                        </td>
                        <td style={{ whiteSpace: 'nowrap' }}>{iocStatusBadge(String(r.lifecycle_status || r.status || 'active').toLowerCase())}</td>
                        <td title={sourceLabel} style={{ whiteSpace: 'normal', overflowWrap: 'anywhere', wordBreak: 'break-word', lineHeight: 1.35 }}>{sourceLabel}</td>
                        <td><span style={confidenceBadgeStyle(confidence)}>{confidence}</span></td>
                        <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', fontVariantNumeric: 'tabular-nums' }}>{formatUserDateTime(resolveIocListTimestamp(r))}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, marginTop: 12, flexWrap: 'wrap' }}>
              <div style={{ color: '#94a3b8', fontSize: 12 }}>
                {Number(pagination.total || 0).toLocaleString('en-US')} saved · Page {pagination.page ?? page} of {pageCount}
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <label style={{ color: '#94a3b8', fontSize: 12 }}>
                  Rows
                  <select
                    value={pageSize}
                    onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }}
                    style={{ marginLeft: 6, background: '#0f172a', color: '#e2e8f0', border: '1px solid #334155', borderRadius: 6, padding: '4px 6px' }}
                  >
                    <option value={25}>25</option>
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                  </select>
                </label>
                <button type="button" className={buttonClassName({ variant: 'secondary' })} disabled={(pagination.page ?? page) <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Prev</button>
                <button type="button" className={buttonClassName({ variant: 'secondary' })} disabled={(pagination.page ?? page) >= pageCount} onClick={() => setPage((p) => p + 1)}>Next</button>
              </div>
            </div>
          </>
        ) : null}
      </section>
    </AppShell>
  );
}

function IOCListPage() {
  const navigate = useNavigate();
  const { canWrite } = useSession();
  const requestConfirm = useAppConfirm();
  const feedback = useAppFeedback();
  const sourceColorIndex = useSourceColorIndex();
  const [rows, setRows] = useState([]);
  // Optimistic per-IOC watchlist state layered over the fetched rows' `watchlisted`.
  // wlOverrides: id -> boolean (set after a click); wlPending: ids with a mutation in flight.
  const [wlOverrides, setWlOverrides] = useState({});
  const [wlPending, setWlPending] = useState(() => new Set());
  const watchlistStateFor = (r) => {
    const id = Number(r?.id);
    if (Number.isInteger(id) && Object.prototype.hasOwnProperty.call(wlOverrides, id)) {
      return Boolean(wlOverrides[id]);
    }
    return Boolean(r?.watchlisted);
  };
  const toggleWatchlist = async (r) => {
    const id = Number(r?.id);
    const publicId = r?.public_id;
    if (!Number.isInteger(id) || !publicId || wlPending.has(id)) return;
    const current = watchlistStateFor(r);
    const { method, optimistic } = planWatchlistToggle(current);
    setWlOverrides((prev) => ({ ...prev, [id]: optimistic })); // optimistic update
    setWlPending((prev) => { const next = new Set(prev); next.add(id); return next; });
    try {
      if (method === 'PUT') await api.put(`/ioc/${encodeURIComponent(publicId)}/watchlist`);
      else await api.delete(`/ioc/${encodeURIComponent(publicId)}/watchlist`);
    } catch (err) {
      setWlOverrides((prev) => ({ ...prev, [id]: current })); // rollback on failure
      feedback.error(apiErrorMessage(err, watchlistToggleErrorMessage(optimistic)));
    } finally {
      setWlPending((prev) => { const next = new Set(prev); next.delete(id); return next; });
    }
  };
  const [summary, setSummary] = useState({ total: 0, unique_ips: 0, by_source: [], by_type: [] });
  const [statsMeta, setStatsMeta] = useState({ calculated_at: null, stale: true, missing: true, refresh_in_progress: false });
  const [pageSize, setPageSize] = useState(25);
  const [page, setPage] = useState(1);
  const [searchInput, setSearchInput] = useState('');
  const [search, setSearch] = useState('');
  const [columnWidths, setColumnWidths] = useState({
    select: 36,
    index: 52,
    ip: 360,
    asn: 84,
    country: 90,
    status: 110,
    source: 260,
    confidence: 120,
    category: 120,
    classifications: 220,
    timestamp: 170
  });
  const [sortState, setSortState] = useState({ key: null, dir: null });
  const [resizeState, setResizeState] = useState(null);
  const [pagination, setPagination] = useState({ page: 1, page_size: 25, listed_items: 0, page_count: 1, mode: 'browse' });
  const [detailObservable, setDetailObservable] = useState('');
  const [detailType, setDetailType] = useState('');
  const [detailSources, setDetailSources] = useState([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [listLoading, setListLoading] = useState(false);
  const [listStatusText, setListStatusText] = useState('');
  const [searchError, setSearchError] = useState('');
  // --- DSL search + async export state ---
  const [dslActive, setDslActive] = useState(false);
  const [dslLoading, setDslLoading] = useState(false);
  const [dslResult, setDslResult] = useState(null); // { normalized_query, conditions, count_display, has_more, next_cursor, warnings, timed_out }
  const [appliedQuery, setAppliedQuery] = useState('');
  const [dslCursorStack, setDslCursorStack] = useState([]); // cursors for previous pages
  // --- Deep Search (async broad query) state ---
  const [deepNotice, setDeepNotice] = useState(null); // { fallback, deep_search_id } while queued
  const [deepResult, setDeepResult] = useState(null); // completed result-browsing metadata
  const [deepCursorStack, setDeepCursorStack] = useState([]);
  const [deepLoading, setDeepLoading] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();
  const deepSearchIdParam = String(searchParams.get('deep_search') || '');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [advMatch, setAdvMatch] = useState('all');
  const [advConditions, setAdvConditions] = useState([newCondition('ioc')]);
  const [syntaxHelpOpen, setSyntaxHelpOpen] = useState(false);
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [exportFormat, setExportFormat] = useState('csv');
  const [exportScope, setExportScope] = useState('all');
  const [exportColumns, setExportColumns] = useState([...DEFAULT_EXPORT_COLUMNS]);
  const [exportBusy, setExportBusy] = useState(false);
  const [exportToast, setExportToast] = useState('');
  const dslSearchInputRef = useRef(null);
  const [summaryLoading, setSummaryLoading] = useState(false);
  const [statsRefreshBusy, setStatsRefreshBusy] = useState(false);
  const [statsToast, setStatsToast] = useState('');
  const statsPollRef = useRef(null);
  const statsRecalcSubmitRef = useRef(false);
  const statsRefreshBusyRef = useRef(false);
  const statsMetaInProgressRef = useRef(false);
  const [suppressionIndex, setSuppressionIndex] = useState(new Map());
  const [suppressionIndexLoading, setSuppressionIndexLoading] = useState(false);
  const [selectedIds, setSelectedIds] = useState(() => new Set());
  const [selectionContextKey, setSelectionContextKey] = useState(IOC_LIST_BROWSE_CONTEXT);
  const [selectionMode, setSelectionMode] = useState(SELECTION_MODE_NONE);
  const [allMatchingQueryContext, setAllMatchingQueryContext] = useState('');
  const [allMatchingCount, setAllMatchingCount] = useState(0);
  const [queryWidePreview, setQueryWidePreview] = useState(null);
  const [queryWidePreviewRetry, setQueryWidePreviewRetry] = useState(0);
  const [bulkToast, setBulkToast] = useState('');
  const [bulkModal, setBulkModal] = useState(null);
  const [bulkReason, setBulkReason] = useState('');
  const [bulkError, setBulkError] = useState('');
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkTagId, setBulkTagId] = useState('');
  const [bulkClassSlug, setBulkClassSlug] = useState('');
  const [bulkTagOptions, setBulkTagOptions] = useState([]);
  const [bulkClassOptions, setBulkClassOptions] = useState([]);
  const [savedSearches, setSavedSearches] = useState([]);
  const [savedSelectedId, setSavedSelectedId] = useState('');
  const [savedModal, setSavedModal] = useState(null);
  const [savedName, setSavedName] = useState('');
  const [savedError, setSavedError] = useState('');
  const [savedBusy, setSavedBusy] = useState(false);
  const [savedDeleteConfirm, setSavedDeleteConfirm] = useState({ ...SAVED_SEARCH_DELETE_CONFIRM_INITIAL });
  const savedDeleteConfirmRef = useRef(null);
  if (!savedDeleteConfirmRef.current) {
    savedDeleteConfirmRef.current = createSavedSearchDeleteConfirmController(setSavedDeleteConfirm);
  }

  const loadSummary = useCallback(async ({ silent = false } = {}) => {
    if (!silent) setSummaryLoading(true);
    try {
      const { data } = await api.get('/ioc/stats', {
        params: { status: 'active' }
      });
      setSummary(data || { total: 0, by_source: [], by_type: [] });
      const inProgress = Boolean(data?.refresh_in_progress);
      statsMetaInProgressRef.current = inProgress;
      setStatsMeta({
        calculated_at: data?.calculated_at || data?.last_update || null,
        stale: Boolean(data?.stale),
        missing: Boolean(data?.missing),
        refresh_in_progress: inProgress
      });
      return data;
    } catch {
      setSummary({ total: 0, by_source: [], by_type: [] });
      statsMetaInProgressRef.current = false;
      setStatsMeta({ calculated_at: null, stale: true, missing: true, refresh_in_progress: false });
      return null;
    } finally {
      if (!silent) setSummaryLoading(false);
    }
  }, []);

  function stopStatsPoll() {
    if (statsPollRef.current) {
      clearInterval(statsPollRef.current);
      statsPollRef.current = null;
    }
  }

  function setStatsBusy(next) {
    statsRefreshBusyRef.current = next;
    setStatsRefreshBusy(next);
  }

  function startStatsPoll({ notifySuccess = false } = {}) {
    stopStatsPoll();
    let attempts = 0;
    statsPollRef.current = setInterval(async () => {
      attempts += 1;
      if (attempts > 60) {
        stopStatsPoll();
        setStatsBusy(false);
        return;
      }
      try {
        const data = await loadSummary({ silent: true });
        if (!data?.refresh_in_progress) {
          stopStatsPoll();
          setStatsBusy(false);
          if (notifySuccess && data?.calculated_at && !data?.missing) {
            feedback.success(IOC_STATS_RECALCULATE_SUCCESS_TOAST);
          }
        }
      } catch {
        /* keep polling until timeout */
      }
    }, 5000);
  }

  async function requestRecalculateStats() {
    if (statsRecalcSubmitRef.current) return;
    statsRecalcSubmitRef.current = true;
    try {
      const result = await runIocStatsRecalculateRequest({
        canWrite,
        isBlocked: () => statsRefreshBusyRef.current || statsMetaInProgressRef.current,
        requestConfirm,
        postRefresh: () => api.post('/ioc/stats/refresh'),
        setBusy: setStatsBusy,
        onOutcome: (kind, payload) => {
          if (kind === 'started') {
            statsMetaInProgressRef.current = true;
            setStatsMeta((prev) => ({ ...prev, refresh_in_progress: true }));
            loadSummary({ silent: true }).catch(() => {});
            startStatsPoll({ notifySuccess: true });
          } else if (kind === 'already_running') {
            feedback.info(IOC_STATS_RECALCULATE_ALREADY_RUNNING_TOAST);
            statsMetaInProgressRef.current = true;
            setStatsMeta((prev) => ({ ...prev, refresh_in_progress: true }));
            loadSummary({ silent: true }).catch(() => {});
            startStatsPoll({ notifySuccess: true });
          } else if (kind === 'error') {
            // Modal keeps the error via AppConfirm; also surface the standard toast.
            feedback.error(apiErrorMessage(payload, 'Failed to start IOC statistics recalculation'));
          }
        }
      });
      if (result.reason === 'cancelled' || result.reason === 'blocked') {
        return;
      }
    } finally {
      statsRecalcSubmitRef.current = false;
    }
  }

  function formatStatsCalculatedAt(value) {
    if (!value) return null;
    const formatted = formatUserDateTime(value);
    return formatted === '-' ? null : formatted;
  }

  const loadData = useCallback(async (targetPage, targetSize) => {
    // When DSL search results or a Deep Search result set are active, the numeric browse
    // pager is disabled; do not overwrite those rows with a browse fetch.
    if (dslActive || deepSearchIdParam) return;
    setListLoading(true);
    setListStatusText('Query is running. Please wait while IOC results are being processed...');
    try {
      const params = {
        page: targetPage,
        page_size: targetSize,
      };
      const listRes = await api.get('/ioc/list', { params });
      const items = listRes.data.items || [];
      setRows(items);
      setPagination(listRes.data.pagination || { page: 1, page_size: 25, listed_items: 0, page_count: 1, mode: 'browse' });
      setListStatusText('');
    } catch {
      setRows([]);
      setListStatusText('Query failed. Please try again.');
    } finally {
      setListLoading(false);
    }
  }, [dslActive, deepSearchIdParam]);

  useEffect(() => {
    loadSummary()
      .then((data) => {
        if (data?.refresh_in_progress) {
          setStatsBusy(true);
          startStatsPoll({ notifySuccess: false });
        }
      })
      .catch(() => {});
    return () => { stopStatsPoll(); };
  }, [loadSummary]);

  useEffect(() => {
    let active = true;
    setSuppressionIndexLoading(true);
    fetchActiveSuppressionIndex()
      .then((idx) => { if (active) setSuppressionIndex(idx); })
      .catch(() => { if (active) setSuppressionIndex(new Map()); })
      .finally(() => { if (active) setSuppressionIndexLoading(false); });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    loadData(page, pageSize);
  }, [page, pageSize, loadData]);

  // Search is triggered only by Enter or Search button.

  useEffect(() => {
    if (!resizeState) return undefined;

    function onMove(e) {
      const delta = e.clientX - resizeState.startX;
      const next = Math.max(60, resizeState.startWidth + delta);
      setColumnWidths((prev) => ({ ...prev, [resizeState.key]: next }));
    }

    function onUp() {
      setResizeState(null);
    }

    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);

    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, [resizeState]);

  function startResize(key, e) {
    e.preventDefault();
    e.stopPropagation();
    setResizeState({ key, startX: e.clientX, startWidth: columnWidths[key] || 120 });
  }

  function nextSort(key) {
    setSortState((prev) => {
      if (prev.key !== key) return { key, dir: 'asc' };
      if (prev.dir === 'asc') return { key, dir: 'desc' };
      if (prev.dir === 'desc') return { key: null, dir: null };
      return { key, dir: 'asc' };
    });
  }

  function sortIndicator(key) {
    if (sortState.key !== key || !sortState.dir) return '';
    return sortState.dir === 'asc' ? ' ?' : ' ?';
  }

  const sortedRows = useMemo(() => {
    if (!sortState.key || !sortState.dir) return rows;

    const val = (r) => {
      if (sortState.key === 'ip') return String(r.ip || '');
      if (sortState.key === 'source') return String(r.display_source || (r.source_names && r.source_names[0]) || '');
      if (sortState.key === 'status') return String(r.lifecycle_status || r.status || '');
      if (sortState.key === 'confidence') return String(r.confidence_effective || (r.confidence_set && r.confidence_set[0]) || '');
      if (sortState.key === 'category') return String(r.observable_type || 'ip');
      if (sortState.key === 'timestamp') return new Date(resolveIocListTimestamp(r) || 0).getTime();
      return '';
    };

    const copy = [...rows];
    copy.sort((a, b) => {
      const av = val(a);
      const bv = val(b);
      const cmp = typeof av === 'number' && typeof bv === 'number'
        ? av - bv
        : String(av).localeCompare(String(bv), undefined, { numeric: true, sensitivity: 'base' });
      return sortState.dir === 'asc' ? cmp : -cmp;
    });
    return copy;
  }, [rows, sortState]);

  const pageIds = useMemo(
    () => sortedRows.map(parseIocRowId).filter((id) => id != null),
    [sortedRows]
  );
  const resultContextKey = iocListResultContextKey({
    dslActive,
    executedQuery: appliedQuery,
    deepSearchId: deepSearchIdParam,
    page,
    pageSize,
    cursor: deepSearchIdParam
      ? (deepCursorStack[deepCursorStack.length - 1] || '')
      : (dslCursorStack[dslCursorStack.length - 1] || '')
  });
  const queryContextKey = iocListQueryContextKey({
    dslActive,
    executedQuery: appliedQuery,
    deepSearchId: deepSearchIdParam
  });
  const selectionDecision = applySelectionForContexts({
    selectionMode,
    allMatchingQueryContext,
    queryContextKey,
    pageContextKey: resultContextKey,
    selectionContextKey
  });
  if (selectionDecision.clearPageSelection || selectionDecision.selectionMode !== selectionMode) {
    if (selectionDecision.clearPageSelection) {
      setSelectedIds(new Set());
      setSelectionContextKey(resultContextKey);
      if (bulkModal) {
        setBulkModal(null);
        setBulkError('');
      }
    }
    if (selectionDecision.selectionMode !== selectionMode) {
      setSelectionMode(selectionDecision.selectionMode);
      if (!selectionDecision.keepAllMatching) {
        setAllMatchingQueryContext('');
        setAllMatchingCount(0);
      }
    }
  }
  const isAllMatching = selectionMode === SELECTION_MODE_ALL_MATCHING && selectionDecision.keepAllMatching;
  const activeSelectedIds = selectedIdsForResultContext(
    selectedIds,
    selectionContextKey,
    resultContextKey
  );
  const selectedCount = activeSelectedIds.size;
  const pageSel = pageSelectionState(activeSelectedIds, pageIds);
  const deepSearchReady = Boolean(deepSearchIdParam) && deepResult?.result_state === 'ready';
  const queryWideQuery = queryWideExecutedQuery({
    deepSearchId: deepSearchIdParam,
    deepResult,
    appliedQuery
  });
  const searchExactCount = deepSearchReady
    ? exactCountFromDeepSearchResult(deepResult)
    : (isFiniteExactMatchCount(dslResult?.exact_count) ? Number(dslResult.exact_count) : null);
  const hasMoreMatches = searchHasMoreMatchesThanPage({
    searchExactCount,
    pageSelectableCount: pageIds.length,
    hasMore: deepSearchReady ? Boolean(deepResult?.has_more) : Boolean(dslResult?.has_more),
    countDisplay: deepSearchReady ? '' : dslResult?.count_display
  });
  const boundQueryWidePreview = bindQueryWidePreview(queryWidePreview, queryWideQuery);
  const exactMatchCount = resolvedExactMatchCount(searchExactCount, queryWidePreview, queryWideQuery);
  const offerSelectAllMatching = shouldOfferSelectAllMatching({
    canWrite,
    dslActive,
    executedQuery: queryWideQuery,
    deepSearchId: deepSearchReady ? deepSearchIdParam : '',
    pageSelectionAll: pageSel.all,
    pageSelectableCount: pageIds.length,
    exactMatchCount
  });
  const queryWidePreviewRequestKey = [
    Number(canWrite),
    Number(dslActive),
    String(deepSearchIdParam || ''),
    String(queryWideQuery || ''),
    Number(pageSel.all),
    String(searchExactCount),
    Number(hasMoreMatches),
    pageIds.length,
    queryWidePreviewRetry
  ].join('|');

  useEffect(() => {
    setQueryWidePreview(null);
    setQueryWidePreviewRetry(0);
  }, [queryContextKey]);

  useEffect(() => {
    if (!shouldRequestQueryWidePreview({
      canWrite,
      dslActive,
      executedQuery: queryWideQuery,
      deepSearchId: deepSearchIdParam,
      pageSelectionAll: pageSel.all,
      pageSelectableCount: pageIds.length,
      searchExactCount,
      hasMoreMatches,
      preview: queryWidePreview
    })) return undefined;
    const query = String(queryWideQuery || '').trim();
    let cancelled = false;
    setQueryWidePreview({
      query,
      status: QUERY_WIDE_PREVIEW_LOADING,
      count: null,
      error: '',
      code: ''
    });
    api.post('/iocs/bulk/query/preview', buildQueryWidePreviewPayload(query))
      .then(({ data }) => {
        if (cancelled) return;
        setQueryWidePreview({ query, ...queryWidePreviewFromSuccess(data) });
      })
      .catch((err) => {
        if (cancelled) return;
        setQueryWidePreview({ query, ...queryWidePreviewFromFailure(err) });
      });
    return () => {
      cancelled = true;
      setQueryWidePreview((prev) => (
        prev?.status === QUERY_WIDE_PREVIEW_LOADING && prev.query === query ? null : prev
      ));
    };
  }, [queryWidePreviewRequestKey]); // eslint-disable-line react-hooks/exhaustive-deps

  function clearIocSelection() {
    setSelectedIds(new Set());
    setSelectionMode(SELECTION_MODE_NONE);
    setAllMatchingQueryContext('');
    setAllMatchingCount(0);
    setSelectionContextKey(resultContextKey);
  }

  function retryQueryWidePreview() {
    setQueryWidePreview(null);
    setQueryWidePreviewRetry((n) => n + 1);
  }

  function selectAllMatching() {
    if (!offerSelectAllMatching) return;
    setSelectionMode(SELECTION_MODE_ALL_MATCHING);
    setAllMatchingQueryContext(queryContextKey);
    setAllMatchingCount(exactMatchCount);
  }

  function toggleRowSelected(id) {
    if (!id || !canWrite) return;
    if (selectionMode === SELECTION_MODE_ALL_MATCHING) return;
    const next = toggleSelectedId(activeSelectedIds, id);
    setSelectedIds(next.selected);
    setSelectionContextKey(resultContextKey);
    setSelectionMode(next.selected.size ? SELECTION_MODE_PAGE : SELECTION_MODE_NONE);
    if (next.capped) {
      setBulkToast(`Selection is limited to ${BULK_TRIAGE_MAX} IOCs.`);
    }
  }

  function togglePageSelected() {
    if (!canWrite) return;
    if (selectionMode === SELECTION_MODE_ALL_MATCHING) {
      clearIocSelection();
      return;
    }
    if (pageSel.all) {
      clearIocSelection();
      return;
    }
    const next = selectPageIds(new Set(), pageIds);
    setSelectedIds(next.selected);
    setSelectionContextKey(resultContextKey);
    setSelectionMode(SELECTION_MODE_PAGE);
    if (next.capped) setBulkToast(`Selection is limited to ${BULK_TRIAGE_MAX} IOCs.`);
  }

  async function openBulkModal(kind) {
    if (!canWrite || (!isAllMatching && selectedCount === 0)) return;
    setBulkError('');
    setBulkReason('');
    setBulkTagId('');
    setBulkClassSlug('');
    if (kind === 'tag') {
      try {
        const res = await api.get('/tags', { params: { active: true, limit: 100 } });
        setBulkTagOptions(Array.isArray(res.data) ? res.data : []);
      } catch {
        setBulkTagOptions([]);
      }
    }
    if (kind === 'classification') {
      try {
        const { data } = await api.get('/threat-classifications');
        setBulkClassOptions(Array.isArray(data) ? data : []);
      } catch {
        setBulkClassOptions([]);
      }
    }
    setBulkModal(kind);
  }

  function closeBulkModal() {
    if (bulkBusy) return;
    setBulkModal(null);
    setBulkError('');
  }

  async function confirmBulkAction() {
    const requireReason = bulkModal === 'suppress' || bulkModal === 'expire';
    const requireChoice = bulkModal === 'tag' || bulkModal === 'classification';
    const choice = bulkModal === 'tag' ? bulkTagId : bulkClassSlug;
    if (bulkConfirmDisabled({ requireReason, reason: bulkReason, requireChoice, choice })) {
      setBulkError(requireReason ? 'Reason is required (min 3 characters).' : 'Select a value to apply.');
      return;
    }
    if (isAllMatching) {
      const path = queryWideBulkPath(bulkModal);
      if (!path || !queryWideQuery) {
        setBulkError('Query-wide bulk requires an executed search query.');
        return;
      }
      setBulkBusy(true);
      setBulkError('');
      try {
        const body = buildQueryWideBulkPayload({
          query: queryWideQuery,
          action: bulkModal,
          tagId: bulkTagId,
          classificationSlug: bulkClassSlug,
          reason: bulkReason.trim(),
          deepSearchId: deepSearchReady ? deepSearchIdParam : ''
        });
        const { data } = await api.post(path, body);
        if (data?.mode === 'async') {
          setBulkToast(formatQueryWideAsyncToast(bulkModal, data.match_count ?? allMatchingCount));
          clearIocSelection();
          setBulkModal(null);
          return;
        }
        setBulkToast(formatBulkTriageSummary(data || {}));
        clearIocSelection();
        setBulkModal(null);
        if (deepSearchReady && deepSearchIdParam) {
          const cursor = deepCursorStack.length ? deepCursorStack[deepCursorStack.length - 1] : null;
          await loadDeepSearchResults(deepSearchIdParam, cursor, { prevStack: deepCursorStack });
        } else if (dslActive && appliedQuery) {
          await runDsl(appliedQuery);
        } else {
          await loadData(page, pageSize);
        }
        fetchActiveSuppressionIndex()
          .then((idx) => setSuppressionIndex(idx))
          .catch(() => {});
      } catch (err) {
        setBulkError(apiErrorMessage(err, 'Bulk action failed'));
      } finally {
        setBulkBusy(false);
      }
      return;
    }
    const ids = bulkIocIdsForVisiblePage(
      { selectedIds: activeSelectedIds, contextKey: selectionContextKey },
      resultContextKey,
      pageIds
    );
    if (!ids.length) {
      setSelectedIds(new Set());
      setBulkModal(null);
      return;
    }
    setBulkBusy(true);
    setBulkError('');
    try {
      let path = '';
      let body = { ioc_ids: ids };
      if (bulkModal === 'tag') {
        path = '/iocs/bulk/tags';
        body.tag_id = Number(bulkTagId);
      } else if (bulkModal === 'classification') {
        path = '/iocs/bulk/classifications';
        body.classification_slug = bulkClassSlug;
      } else if (bulkModal === 'suppress') {
        path = '/iocs/bulk/suppress';
        body.reason = bulkReason.trim();
      } else if (bulkModal === 'expire') {
        path = '/iocs/bulk/expire';
        body.reason = bulkReason.trim();
      } else {
        return;
      }
      const { data } = await api.post(path, body);
      setBulkToast(formatBulkTriageSummary(data || {}));
      setSelectedIds(remainingSelectedAfterBulk(data?.results || []));
      setBulkModal(null);
      if (deepSearchReady && deepSearchIdParam) {
        const cursor = deepCursorStack.length ? deepCursorStack[deepCursorStack.length - 1] : null;
        await loadDeepSearchResults(deepSearchIdParam, cursor, { prevStack: deepCursorStack });
      } else if (dslActive && appliedQuery) {
        await runDsl(appliedQuery);
      } else {
        await loadData(page, pageSize);
      }
      fetchActiveSuppressionIndex()
        .then((idx) => setSuppressionIndex(idx))
        .catch(() => {});
    } catch (err) {
      setBulkError(apiErrorMessage(err, 'Bulk action failed'));
    } finally {
      setBulkBusy(false);
    }
  }

  async function openSourceDetails(row) {
    const obs = row.observable || row.ip;
    const obsType = row.observable_type || 'ip';
    setDetailObservable(obs);
    setDetailType(obsType);
    setDetailSources([]);
    setDetailLoading(true);
    try {
      const res = await api.get('/ioc/observable/sources', { params: { observable: obs, type: obsType } });
      setDetailSources(res.data?.sources || []);
    } catch {
      setDetailSources([]);
    } finally {
      setDetailLoading(false);
    }
  }

  function iocListSourceLabel(row) {
    return row.display_source || (row.source_names && row.source_names[0]) || 'No active source';
  }

  function formatIocListPaginationText(pag, summaryTotal, searchQuery) {
    const fmt = (n) => Number(n || 0).toLocaleString('en-US');
    const page = pag.page ?? 1;
    const pageCount = pag.page_count ?? pag.total_pages ?? 1;
    const listed = pag.listed_items ?? pag.total ?? 0;
    const global = pag.global_total ?? summaryTotal ?? listed;
    const mode = pag.mode ?? (searchQuery ? 'search' : 'browse');

    let scope;
    if (mode === 'search' || searchQuery) {
      if (listed === 0) {
        scope = 'No matching IOC found across active, expired, and suppressed records';
      } else if (!pag.is_capped && listed < 2000) {
        scope = `Showing ${fmt(listed)} matching IOC${listed === 1 ? '' : 's'} across all statuses`;
      } else {
        scope = `Showing first ${fmt(listed)} matches across all statuses`;
      }
    } else if (mode === 'filter') {
      scope = pag.is_capped
        ? `Showing latest ${fmt(listed)} filtered IOCs`
        : `Showing ${fmt(listed)} filtered IOC${listed === 1 ? '' : 's'}`;
    } else if (pag.is_capped) {
      scope = `Showing latest ${fmt(listed)} active IOCs`;
    } else {
      scope = `Showing ${fmt(listed)} active IOC${listed === 1 ? '' : 's'}`;
    }
    return `${scope} | Page ${page} / ${pageCount}`;
  }

  const typeCounts = {
    ip: summary.by_type?.find((x) => x.observable_type === 'ip')?.count || 0,
    url: summary.by_type?.find((x) => x.observable_type === 'url')?.count || 0,
    domain: summary.by_type?.find((x) => x.observable_type === 'domain')?.count || 0,
    ipv6: summary.by_type?.find((x) => x.observable_type === 'ipv6')?.count || 0,
    hash: summary.by_type?.find((x) => x.observable_type === 'hash')?.count
      ?? summary.by_type?.reduce((acc, x) => acc + (FILE_HASH_TYPES.has(x.observable_type) ? Number(x.count || 0) : 0), 0)
      ?? 0
  };

  const statsCalculatedLabel = formatStatsCalculatedAt(statsMeta.calculated_at);
  const statsRecalcDisabled = shouldDisableIocStatsRecalculateButton({
    canWrite,
    busy: statsRefreshBusy,
    refreshInProgress: statsMeta.refresh_in_progress
  });
  const statsNumber = (n) => summaryLoading ? '—' : Number(n || 0).toLocaleString('en-US');

  const confidenceBadgeStyle = (confidence) => ({
    display: 'inline-block',
    borderRadius: 999,
    padding: '4px 10px',
    fontSize: 12,
    fontWeight: 700,
    textTransform: 'capitalize',
    background: confidence === 'high' ? 'rgba(127,29,29,0.25)' : confidence === 'medium' ? 'rgba(180,83,9,0.25)' : 'rgba(22,101,52,0.25)',
    color: confidence === 'high' ? '#fca5a5' : confidence === 'medium' ? '#fcd34d' : '#86efac',
    border: `1px solid ${confidence === 'high' ? '#7f1d1d' : confidence === 'medium' ? '#b45309' : '#166534'}`
  });

  // Structural parse errors map to the single friendly hint; field/operator-level
  // errors (Unknown field, unsupported operator, invalid date, ...) surface verbatim.
  const STRUCTURAL_ERROR_CODES = new Set([
    'empty_query', 'no_conditions', 'expected_field', 'expected_operator',
    'unexpected_token', 'unexpected_character', 'unclosed_quote', 'unclosed_parenthesis'
  ]);
  const INVALID_SYNTAX_HINT = 'Invalid search syntax. Example: ioc contains "example.com"';

  const qBoot = useRef(false);
  const runDsl = useCallback(async (query, cursor, { prevStack } = {}) => {
    setDslLoading(true);
    setSearchError('');
    try {
      const { data } = await api.post('/iocs/search', { query, page_size: pageSize, cursor: cursor || null });

      // Expensive / non-index-friendly query (or one auto-converted after the interactive
      // timeout): the server queued it as a background Deep Search and returned 202. Keep the
      // entered query + filter chips intact and show a calm informational banner — never the
      // red timeout error.
      if (isDeepSearchResponse(data)) {
        setRows([]);
        setDeepNotice({ fallback: Boolean(data.fallback), deep_search_id: data.deep_search_id });
        setDslResult({
          normalized_query: data.normalized_query,
          conditions: data.conditions || [],
          count_display: null,
          exact_count: null,
          has_more: false,
          next_cursor: null,
          warnings: [],
          timed_out: false,
          deep_search: true
        });
        setDslActive(true);
        setAppliedQuery(query);
        if (prevStack) setDslCursorStack(prevStack);
        return;
      }

      setDeepNotice(null);
      setRows(data.items || []);
      setDslResult((prev) => ({
        normalized_query: data.normalized_query,
        conditions: data.conditions || [],
        // The count is computed on the first page only; preserve it while paging.
        count_display: cursor ? (prev?.count_display ?? data.count_display) : data.count_display,
        exact_count: cursor ? (prev?.exact_count ?? data.exact_count) : data.exact_count,
        has_more: Boolean(data.has_more),
        next_cursor: data.next_cursor || null,
        warnings: data.warnings || [],
        timed_out: false
      }));
      setDslActive(true);
      setAppliedQuery(query);
      if (prevStack) setDslCursorStack(prevStack);
    } catch (err) {
      const payload = err?.response?.data;
      const code = payload?.error?.code;
      const msg = STRUCTURAL_ERROR_CODES.has(code)
        ? INVALID_SYNTAX_HINT
        : (payload?.message || INVALID_SYNTAX_HINT);
      setSearchError(msg);
    } finally {
      setDslLoading(false);
    }
  }, [pageSize]);

  useEffect(() => {
    if (qBoot.current) return;
    const q = String(searchParams.get('q') || '').trim();
    if (!q) return;
    qBoot.current = true;
    setSearchInput(q);
    setAppliedQuery(q);
    runDsl(q, null, { prevStack: [] });
  }, [searchParams, runDsl]);

  function applyDsl() {
    const query = String(searchInput || '').trim();
    if (!query) {
      setSearchError(INVALID_SYNTAX_HINT);
      return;
    }
    exitDeepSearchResults();
    setDslCursorStack([]);
    runDsl(query, null, { prevStack: [] });
  }

  const refreshSavedSearches = useCallback(async () => {
    try {
      const { data } = await api.get('/iocs/saved-searches');
      setSavedSearches(Array.isArray(data?.saved_searches) ? data.saved_searches : []);
    } catch {
      /* listing is best-effort */
    }
  }, []);

  useEffect(() => { refreshSavedSearches(); }, [refreshSavedSearches]);

  function applySavedSearch(id) {
    setSavedSelectedId(id);
    if (!id) return;
    const found = savedSearches.find((s) => s.id === id);
    const query = String(found?.original_query || '').trim();
    if (!query) return;
    setSearchInput(query);
    exitDeepSearchResults();
    setDslCursorStack([]);
    runDsl(query, null, { prevStack: [] });
  }

  function openSaveSearchModal() {
    setSavedError('');
    setSavedName('');
    setSavedModal('save');
  }

  function openRenameSearchModal() {
    const found = savedSearches.find((s) => s.id === savedSelectedId);
    setSavedError('');
    setSavedName(found?.name || '');
    setSavedModal('rename');
  }

  async function submitSavedSearchModal() {
    const query = String(searchInput || appliedQuery || '').trim();
    setSavedBusy(true);
    setSavedError('');
    try {
      if (savedModal === 'save') {
        const payload = savedSearchCreatePayload({ name: savedName, query });
        if (!payload.ok) {
          setSavedError('Name and a search query are required.');
          return;
        }
        const { data } = await api.post('/iocs/saved-searches', payload.body);
        await refreshSavedSearches();
        setSavedSelectedId(data?.saved_search?.id || '');
        setSavedModal(null);
      } else if (savedModal === 'rename' && savedSelectedId) {
        const name = String(savedName || '').trim();
        if (!name) {
          setSavedError('Name is required.');
          return;
        }
        await api.patch(`/iocs/saved-searches/${savedSelectedId}`, { name });
        await refreshSavedSearches();
        setSavedModal(null);
      }
    } catch (err) {
      setSavedError(savedSearchErrorMessage(err?.response?.data));
    } finally {
      setSavedBusy(false);
    }
  }

  function openDeleteSavedSearchConfirm() {
    const target = captureSavedSearchDeleteTarget(savedSearches, savedSelectedId);
    if (!target) return;
    setSavedError('');
    savedDeleteConfirmRef.current.request(target);
  }

  function cancelDeleteSavedSearchConfirm() {
    savedDeleteConfirmRef.current.cancel();
  }

  async function confirmDeleteSavedSearch() {
    const result = await savedDeleteConfirmRef.current.confirm(
      (id) => api.delete(`/iocs/saved-searches/${id}`)
    );
    if (!result.ok) return;
    setSavedError('');
    setSavedSelectedId((cur) => savedSelectedIdAfterDelete(cur, result.deletedId));
    await refreshSavedSearches();
  }

  function exitDeepSearchResults() {
    if (deepSearchIdParam) {
      // Drop the ?deep_search= param without disturbing other query state.
      const next = new URLSearchParams(searchParams);
      next.delete('deep_search');
      setSearchParams(next, { replace: true });
    }
    setDeepResult(null);
    setDeepCursorStack([]);
  }

  function clearDsl() {
    setSearchInput('');
    setSearchError('');
    setAppliedQuery('');
    setDslResult(null);
    setDslCursorStack([]);
    setDslActive(false);
    setDeepNotice(null);
    exitDeepSearchResults();
    setPage(1);
  }

  function dslNextPage() {
    if (!dslResult?.next_cursor) return;
    setDslCursorStack((stack) => [...stack, dslResult.next_cursor]);
    runDsl(appliedQuery, dslResult.next_cursor);
  }

  function dslPrevPage() {
    setDslCursorStack((stack) => {
      const next = stack.slice(0, -1);
      const cursor = next.length ? next[next.length - 1] : null;
      runDsl(appliedQuery, cursor, { prevStack: next });
      return next;
    });
  }

  // ---- Deep Search result browsing (opened from Action Center: /ioc?deep_search=<id>) ----
  // Fetches a keyset page of a COMPLETED deep search's materialized results and renders them
  // in the IOC table. Never re-runs the expensive original query synchronously.
  const loadDeepSearchResults = useCallback(async (id, cursor, { prevStack } = {}) => {
    if (!id) return;
    setDeepLoading(true);
    setSearchError('');
    try {
      const params = { page_size: pageSize };
      if (cursor) params.cursor = cursor;
      const { data } = await api.get(`/iocs/deep-searches/${encodeURIComponent(id)}/results`, { params });
      setDeepResult({
        deep_search_id: data.deep_search_id,
        status: data.status,
        result_state: data.result_state,
        normalized_query: data.normalized_query,
        conditions: data.conditions || [],
        match_count: data.match_count,
        has_more: Boolean(data.has_more),
        next_cursor: data.next_cursor || null
      });
      setRows(data.result_state === 'ready' ? (data.items || []) : []);
      setDslActive(false);
      setDeepNotice(null);
      if (prevStack) setDeepCursorStack(prevStack);
    } catch (err) {
      setSearchError(apiErrorMessage(err, 'Failed to load deep search results'));
      setRows([]);
      setDeepResult((prev) => prev || { result_state: 'error', conditions: [], normalized_query: '' });
    } finally {
      setDeepLoading(false);
    }
  }, [pageSize]);

  useEffect(() => {
    if (deepSearchIdParam) {
      setDeepCursorStack([]);
      loadDeepSearchResults(deepSearchIdParam, null, { prevStack: [] });
    } else {
      setDeepResult(null);
      setDeepCursorStack([]);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deepSearchIdParam, pageSize]);

  function deepResultsNextPage() {
    if (!deepResult?.next_cursor) return;
    setDeepCursorStack((stack) => [...stack, deepResult.next_cursor]);
    loadDeepSearchResults(deepSearchIdParam, deepResult.next_cursor);
  }

  function deepResultsPrevPage() {
    setDeepCursorStack((stack) => {
      const next = stack.slice(0, -1);
      const cursor = next.length ? next[next.length - 1] : null;
      loadDeepSearchResults(deepSearchIdParam, cursor, { prevStack: next });
      return next;
    });
  }

  function addAdvCondition() {
    setAdvConditions((list) => [...list, newCondition('ioc')]);
  }
  function removeAdvCondition(idx) {
    setAdvConditions((list) => (list.length <= 1 ? list : list.filter((_, i) => i !== idx)));
  }
  function updateAdvCondition(idx, patch) {
    setAdvConditions((list) => list.map((c, i) => {
      if (i !== idx) return c;
      const next = { ...c, ...patch };
      if (patch.field && patch.field !== c.field) {
        next.operator = defaultOperatorFor(patch.field);
        next.value = '';
        next.value2 = '';
      }
      return next;
    }));
  }
  function resetAdvanced() {
    setAdvMatch('all');
    setAdvConditions([newCondition('ioc')]);
  }
  function applyAdvancedSearch() {
    const dsl = buildDslFromConditions(advMatch, advConditions);
    if (!dsl) {
      setSearchError('Add at least one complete condition.');
      return;
    }
    setSearchInput(dsl);
    exitDeepSearchResults();
    setDslCursorStack([]);
    runDsl(dsl, null, { prevStack: [] });
  }

  // Remove a single active-condition chip: rebuild the query from the remaining
  // conditions (Match All / AND) and re-run, or clear when none remain.
  function removeChip(idx) {
    const remaining = (dslResult?.conditions || []).filter((_, i) => i !== idx);
    if (!remaining.length) { clearDsl(); return; }
    const dsl = remaining.map((c) => {
      const field = c.field;
      const op = c.operator;
      const q = (v) => `"${String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
      if (op === 'in' || op === 'not_in') return `${field} ${op} (${(c.values || []).map(q).join(', ')})`;
      if (op === 'between') return `${field} between ${q(c.dates[0])} AND ${q(c.dates[1])}`;
      if (op === 'before' || op === 'after') return `${field} ${op} ${q(c.dates[0])}`;
      return `${field} ${op} ${q((c.values || [])[0] ?? '')}`;
    }).join(' AND ');
    setSearchInput(dsl);
    exitDeepSearchResults();
    setDslCursorStack([]);
    runDsl(dsl, null, { prevStack: [] });
  }

  useEffect(() => {
    if (!exportToast) return undefined;
    const t = setTimeout(() => setExportToast(''), 8000);
    return () => clearTimeout(t);
  }, [exportToast]);

  async function createExport() {
    if (!appliedQuery || exportBusy) return;
    setExportBusy(true);
    try {
      await api.post('/iocs/search-exports', {
        query: appliedQuery,
        format: exportFormat,
        scope: exportScope,
        columns: exportColumns
      });
      setExportModalOpen(false);
      setExportToast('Export task created. Track its progress in Action Center.');
    } catch (err) {
      setSearchError(apiErrorMessage(err, 'Failed to create export'));
    } finally {
      setExportBusy(false);
    }
  }

  const paginationLabel = formatIocListPaginationText(pagination, summary.total, search);
  const isSearchMode = Boolean(search) || dslActive;
  const deepSearchPending = isDeepSearchPending({ deepNotice, deepResult });
  const showIocListResultChrome = shouldShowIocListResultChrome({ deepNotice, deepResult });
  // Single effective pagination model for the currently displayed result set. Both the top
  // (results-summary) control and the bottom control consume this so they can never diverge:
  // Deep Search cursor paging when a completed result set is being browsed, otherwise normal
  // offset paging. DSL search keeps its own top control (bottom is hidden for DSL).
  const normalPageCount = pagination.page_count ?? pagination.total_pages ?? 1;
  const iocListPagination = buildIocListEffectivePagination({
    deepSearchReady,
    deep: {
      hasPrevious: deepCursorStack.length > 0,
      hasNext: Boolean(deepResult?.has_more),
      loading: deepLoading,
      goPrevious: deepResultsPrevPage,
      goNext: deepResultsNextPage
    },
    normal: {
      page: pagination.page,
      pageCount: normalPageCount,
      goPrevious: () => setPage((p) => Math.max(p - 1, 1)),
      goNext: () => setPage((p) => Math.min(p + 1, normalPageCount))
    }
  });
  const savedDeleteCopy = savedSearchDeleteConfirmCopy(savedDeleteConfirm.target?.name);

  return (
    <AppShell>
      <section className="ioc-list-page" style={{ border: '1px solid #334155', borderRadius: 12, background: '#111827', padding: 16 }}>
      <h2 style={{ marginTop: 0, color: '#f1f5f9' }}>IOC List</h2>

      <div style={{ marginBottom: 14, padding: '12px 14px', border: '1px solid #334155', borderRadius: 10, background: '#0f172a' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
          <div>
            <div style={{ fontSize: 14, fontWeight: 600, color: '#e2e8f0' }}>IOC Stats</div>
            <div style={{ fontSize: 11, color: '#64748b', marginTop: 4, lineHeight: 1.45 }}>
              Stats are calculated nightly
              {statsCalculatedLabel ? ` · Last calculated: ${statsCalculatedLabel}` : ''}
              {statsMeta.refresh_in_progress ? ' · Stats recalculation is running…' : ''}
              {statsMeta.missing ? ' · Stats are being prepared' : ''}
            </div>
          </div>
          {canWrite ? (
            <button
              type="button"
              disabled={statsRecalcDisabled}
              onClick={() => requestRecalculateStats().catch(() => {})}
              style={{
                padding: '6px 10px',
                borderRadius: 8,
                border: '1px solid #475569',
                background: '#1f2937',
                color: '#e2e8f0',
                fontSize: 12,
                fontWeight: 600,
                cursor: statsRecalcDisabled ? 'not-allowed' : 'pointer',
                opacity: statsRecalcDisabled ? 0.72 : 1
              }}
            >
              {iocStatsRecalculateButtonLabel({
                busy: statsRefreshBusy,
                refreshInProgress: statsMeta.refresh_in_progress
              })}
            </button>
          ) : null}
        </div>
        {statsToast ? (
          <div style={{ marginBottom: 10, fontSize: 12, color: '#93c5fd' }}>{statsToast}</div>
        ) : null}
        {bulkToast ? (
          <div style={{ marginBottom: 10, fontSize: 12, color: '#93c5fd' }}>{bulkToast}</div>
        ) : null}
        {exportToast ? (
          <div style={{
            marginBottom: 10,
            padding: '10px 12px',
            borderRadius: 8,
            border: '1px solid #1d4ed8',
            background: 'rgba(37, 99, 235, 0.12)',
            color: '#93c5fd',
            fontSize: 13,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            flexWrap: 'wrap'
          }}
          >
            <span>{exportToast}</span>
            <button
              type="button"
              onClick={() => navigate('/action-center')}
              style={{
                padding: '6px 10px',
                borderRadius: 8,
                border: '1px solid #2563eb',
                background: '#1e293b',
                color: '#93c5fd',
                fontSize: 12,
                fontWeight: 600,
                cursor: 'pointer'
              }}
            >
              Open Action Center
            </button>
          </div>
        ) : null}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(6, minmax(120px, 1fr))', gap: 10, marginBottom: 14 }}>
          <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#111827', opacity: summaryLoading ? 0.72 : 1 }}>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>Total Records</div>
            <div style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0' }}>{statsNumber(summary.total)}</div>
          </div>
          <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#111827', opacity: summaryLoading ? 0.72 : 1 }}>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>IP</div>
            <div style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0' }}>{statsNumber(typeCounts.ip)}</div>
          </div>
          <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#111827', opacity: summaryLoading ? 0.72 : 1 }}>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>URL</div>
            <div style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0' }}>{statsNumber(typeCounts.url)}</div>
          </div>
          <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#111827', opacity: summaryLoading ? 0.72 : 1 }}>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>Hash (MD5/SHA*)</div>
            <div style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0' }}>{statsNumber(typeCounts.hash)}</div>
          </div>
          <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#111827', opacity: summaryLoading ? 0.72 : 1 }}>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>Domain</div>
            <div style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0' }}>{statsNumber(typeCounts.domain)}</div>
          </div>
          <div style={{ border: '1px solid #334155', borderRadius: 10, padding: '10px 12px', background: '#111827', opacity: summaryLoading ? 0.72 : 1 }}>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>IPv6</div>
            <div style={{ fontSize: 22, fontWeight: 700, color: '#e2e8f0' }}>{statsNumber(typeCounts.ipv6)}</div>
          </div>
        </div>
        <div style={{ borderTop: '1px solid #1e293b', paddingTop: 12 }}>
          <div style={{ fontSize: 13, color: '#94a3b8', marginBottom: 8 }}>Top 5 sources</div>
          <div style={{ fontSize: 14, display: 'grid', gap: 6 }}>
            {summaryLoading ? (
              <span style={{ color: '#64748b' }}>Preparing cached stats…</span>
            ) : summary.by_source.length ? summary.by_source.slice(0, 5).map((s, idx) => (
              <div key={s.source_name} style={{ display: 'flex', justifyContent: 'space-between', gap: 12, borderBottom: '1px dashed #334155', paddingBottom: 4 }}>
                <span style={{ color: '#cbd5e1' }}>{idx + 1}. {s.source_name}</span>
                <b style={{ color: '#e2e8f0' }}>{Number(s.count || 0).toLocaleString('en-US')}</b>
              </div>
            )) : (
              <span style={{ color: '#94a3b8' }}>{statsMeta.missing ? 'Stats are being prepared' : 'No data'}</span>
            )}
          </div>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr auto auto auto auto', gap: 8, marginBottom: 10, alignItems: 'center' }}>
        <input
          ref={dslSearchInputRef}
          placeholder='Example: ioc contains "example.com" AND tag contains "mirai"'
          value={searchInput}
          onChange={(e) => {
            setSearchInput(e.target.value);
            if (searchError) setSearchError('');
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              applyDsl();
            }
          }}
        />
        <button onClick={applyDsl} disabled={dslLoading}>{dslLoading ? 'Searching…' : 'Search'}</button>
        <button onClick={() => setAdvancedOpen((v) => !v)} style={advancedOpen ? { borderColor: '#3b82f6', color: '#93c5fd' } : undefined}>Advanced Search</button>
        <button onClick={clearDsl}>Clear</button>
        <button onClick={() => setSyntaxHelpOpen((v) => !v)}>Syntax Help</button>
      </div>

      <div style={{ display: 'flex', gap: 8, marginBottom: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        <select
          value={savedSelectedId}
          onChange={(e) => applySavedSearch(e.target.value)}
          style={{ minWidth: 220, maxWidth: 360 }}
          aria-label="Saved searches"
        >
          <option value="">Saved searches</option>
          {savedSearches.map((s) => (
            <option key={s.id} value={s.id}>{s.name}</option>
          ))}
        </select>
        {canWrite ? (
          <>
            <button type="button" onClick={openSaveSearchModal} disabled={savedBusy || savedDeleteConfirm.submitting || !(String(searchInput || appliedQuery || '').trim())}>
              Save search
            </button>
            <button type="button" onClick={openRenameSearchModal} disabled={savedBusy || savedDeleteConfirm.submitting || !savedSelectedId}>Rename</button>
            <button type="button" onClick={openDeleteSavedSearchConfirm} disabled={savedBusy || savedDeleteConfirm.submitting || !savedSelectedId}>Delete</button>
          </>
        ) : null}
        {savedError && !savedModal && !savedDeleteConfirm.open ? <span style={{ color: '#fca5a5', fontSize: 13 }}>{savedError}</span> : null}
      </div>

      {savedModal ? (
        <ModalOverlay
          title={savedModal === 'rename' ? 'Rename saved search' : 'Save search'}
          onClose={savedBusy ? undefined : () => setSavedModal(null)}
          footer={(
            <>
              <button type="button" onClick={() => setSavedModal(null)} disabled={savedBusy}>Cancel</button>
              <button type="button" onClick={submitSavedSearchModal} disabled={savedBusy}>
                {savedBusy ? 'Saving…' : (savedModal === 'rename' ? 'Rename' : 'Save')}
              </button>
            </>
          )}
        >
          <label style={{ display: 'grid', gap: 6, color: '#e2e8f0', fontSize: 13 }}>
            Name
            <input
              value={savedName}
              onChange={(e) => setSavedName(e.target.value)}
              autoFocus
              maxLength={120}
            />
          </label>
          {savedError ? <div style={{ marginTop: 10, color: '#fca5a5', fontSize: 13 }}>{savedError}</div> : null}
        </ModalOverlay>
      ) : null}

      {savedDeleteConfirm.open ? (
        <ModalOverlay
          size="sm"
          title={savedDeleteCopy.title}
          description={savedDeleteCopy.description}
          onClose={savedDeleteConfirm.submitting ? undefined : cancelDeleteSavedSearchConfirm}
          initialFocus="cancel"
          footer={(
            <>
              <button
                type="button"
                className={buttonClassName({ variant: 'secondary' })}
                data-modal-cancel
                onClick={cancelDeleteSavedSearchConfirm}
                disabled={savedDeleteConfirm.submitting}
              >
                Cancel
              </button>
              <button
                type="button"
                className={buttonClassName({ variant: 'dangerSolid' })}
                onClick={() => { confirmDeleteSavedSearch().catch(() => {}); }}
                disabled={savedDeleteConfirm.submitting}
              >
                {savedDeleteConfirm.submitting ? 'Deleting…' : 'Delete saved search'}
              </button>
            </>
          )}
        >
          {savedDeleteConfirm.error ? (
            <div
              role="alert"
              style={{ marginTop: 4, padding: '8px 10px', borderRadius: 8, border: '1px solid #7f1d1d', color: '#fca5a5', background: 'rgba(127,29,29,0.2)', fontSize: 13 }}
            >
              {savedDeleteConfirm.error}
            </div>
          ) : null}
        </ModalOverlay>
      ) : null}

      {searchError && (
        <div style={{ marginBottom: 10, padding: 10, background: 'rgba(127,29,29,0.2)', border: '1px solid #7f1d1d', borderRadius: 6, color: '#fca5a5', fontWeight: 600 }}>
          {searchError}
        </div>
      )}

      {advancedOpen && (
        <div style={{ marginBottom: 10, padding: 12, border: '1px solid #334155', borderRadius: 10, background: '#0f172a' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 16, marginBottom: 10 }}>
            <span style={{ fontSize: 13, color: '#cbd5e1', fontWeight: 600 }}>Match:</span>
            <label style={{ color: '#e2e8f0', fontSize: 13 }}>
              <input type="radio" name="advMatch" checked={advMatch === 'all'} onChange={() => setAdvMatch('all')} /> All conditions (AND)
            </label>
            <label style={{ color: '#e2e8f0', fontSize: 13 }}>
              <input type="radio" name="advMatch" checked={advMatch === 'any'} onChange={() => setAdvMatch('any')} /> Any condition (OR)
            </label>
          </div>
          {advConditions.map((cond, idx) => {
            const spec = FIELD_BY_NAME[cond.field] || SEARCH_FIELDS[0];
            const inCell = { padding: '6px 8px', borderRadius: 8, border: '1px solid #334155', background: '#111827', color: '#e2e8f0', fontSize: 13 };
            return (
              <div key={idx} style={{ marginBottom: 8 }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <select style={inCell} value={cond.field} onChange={(e) => updateAdvCondition(idx, { field: e.target.value })}>
                  {SEARCH_FIELDS.map((f) => <option key={f.name} value={f.name}>{f.label}</option>)}
                </select>
                <select style={inCell} value={cond.operator} onChange={(e) => updateAdvCondition(idx, { operator: e.target.value })}>
                  {spec.operators.map((op) => <option key={op} value={op}>{OPERATOR_LABELS[op] || op}</option>)}
                </select>
                {cond.operator === 'between' ? (
                  <>
                    <input style={inCell} placeholder="YYYY-MM-DD" value={cond.value} onChange={(e) => updateAdvCondition(idx, { value: e.target.value })} />
                    <span style={{ color: '#94a3b8', fontSize: 13 }}>and</span>
                    <input style={inCell} placeholder="YYYY-MM-DD" value={cond.value2} onChange={(e) => updateAdvCondition(idx, { value2: e.target.value })} />
                  </>
                ) : (cond.operator === 'in' || cond.operator === 'not_in') ? (
                  <input style={{ ...inCell, minWidth: 260 }} placeholder="comma,separated,values" value={cond.value} onChange={(e) => updateAdvCondition(idx, { value: e.target.value })} />
                ) : spec.kind === 'enum' && spec.values ? (
                  <select style={inCell} value={cond.value} onChange={(e) => updateAdvCondition(idx, { value: e.target.value })}>
                    <option value="">— select —</option>
                    {spec.values.map((v) => <option key={v} value={v}>{v}</option>)}
                  </select>
                ) : (
                  <input style={{ ...inCell, minWidth: 220 }} placeholder={spec.kind === 'date' ? 'YYYY-MM-DD' : 'value'} value={cond.value} onChange={(e) => updateAdvCondition(idx, { value: e.target.value })} />
                )}
                <button onClick={() => removeAdvCondition(idx)} disabled={advConditions.length <= 1} title="Remove condition">✕</button>
              </div>
              {spec.hint ? (
                <div style={{ marginTop: 4, marginLeft: 2, color: '#64748b', fontSize: 11 }}>{spec.hint}</div>
              ) : null}
              </div>
            );
          })}
          <div style={{ display: 'flex', gap: 8, marginTop: 6, flexWrap: 'wrap', alignItems: 'center' }}>
            <button onClick={addAdvCondition}>Add condition</button>
            <button onClick={resetAdvanced}>Reset</button>
            <button onClick={applyAdvancedSearch}>Apply Search</button>
            <code style={{ marginLeft: 'auto', fontSize: 12, color: '#7dd3fc', maxWidth: '60%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {buildDslFromConditions(advMatch, advConditions) || '—'}
            </code>
          </div>
        </div>
      )}

      {syntaxHelpOpen && (
        <div style={{ marginBottom: 10, padding: 12, border: '1px solid #334155', borderRadius: 10, background: '#0b1120', color: '#cbd5e1', fontSize: 13, lineHeight: 1.6 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between' }}>
            <b style={{ color: '#e2e8f0' }}>Search Syntax</b>
            <button onClick={() => setSyntaxHelpOpen(false)}>Close</button>
          </div>
          <SearchDslSyntaxHelpBody />
        </div>
      )}

      {/* Calm, non-error banner when an expensive query was queued as a background Deep
          Search (classified up front, or auto-continued after the interactive timeout). */}
      {deepSearchPending && (() => {
        const notice = deepSearchNotice({ fallback: deepNotice.fallback });
        return (
          <div style={{ marginBottom: 10, padding: '12px 14px', border: '1px solid #1d4ed8', borderRadius: 10, background: 'rgba(37,99,235,0.12)' }}>
            <div style={{ color: '#bfdbfe', fontWeight: 600, marginBottom: 4 }}>{notice.title}</div>
            <div style={{ color: '#cbd5e1', fontSize: 13, marginBottom: 8 }}>{notice.body}</div>
            <button
              type="button"
              onClick={() => navigate(deepSearchActionCenterPath(deepNotice.deep_search_id))}
              className={buttonClassName({ variant: 'primary' })}
            >
              View in Action Center
            </button>
          </div>
        );
      })()}

      {/* Deep Search RESULT browsing mode (opened from Action Center). */}
      {deepResult && (
        <div style={{ marginBottom: 10, padding: '10px 12px', border: '1px solid #1d4ed8', borderRadius: 10, background: '#0f172a' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center', marginBottom: 8 }}>
            <span style={{ padding: '2px 8px', borderRadius: 999, background: '#1e293b', border: '1px solid #2563eb', color: '#93c5fd', fontSize: 12, fontWeight: 600 }}>Deep Search results</span>
            {(deepResult.conditions || []).map((c, idx) => (
              <span key={idx} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '3px 8px', borderRadius: 999, background: '#1e293b', border: '1px solid #334155', color: '#e2e8f0', fontSize: 12 }}>
                {chipLabel(c)}
              </span>
            ))}
            <button onClick={exitDeepSearchResults} style={{ fontSize: 12, marginLeft: 'auto' }}>Exit results</button>
          </div>
          {deepResult.result_state === 'ready' ? (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center' }}>
              <span style={{ color: '#e2e8f0', fontWeight: 600 }}>
                {deepResult.match_count == null ? '—' : `${Number(deepResult.match_count).toLocaleString('en-US')} matching IOCs`}
              </span>
              <div style={{ marginLeft: 'auto', display: 'flex', gap: 8, alignItems: 'center' }}>
                <button onClick={iocListPagination.goPrevious} disabled={!iocListPagination.canGoPrevious}>Prev</button>
                <button onClick={iocListPagination.goNext} disabled={!iocListPagination.canGoNext}>Next</button>
                <button onClick={() => { setAppliedQuery(deepResult.normalized_query || ''); setExportScope('all'); setExportModalOpen(true); }} disabled={exportBusy}>Export matching IOCs</button>
              </div>
            </div>
          ) : (
            <div style={{ color: '#cbd5e1', fontSize: 13 }}>
                {deepResult.result_state === 'expired'
                  ? 'This deep search result set has expired and is no longer available. Run the search again to rebuild it.'
                  : deepResult.result_state === 'error'
                    ? 'The deep search results could not be loaded.'
                    : `This deep search is ${deepResult.status || 'processing'}. Results will appear here once it completes.`}
                {' '}
                <button type="button" style={{ fontSize: 12 }} onClick={() => navigate(deepSearchActionCenterPath(deepResult.deep_search_id))}>Open Action Center</button>
            </div>
          )}
        </div>
      )}

      {dslActive && dslResult && (
        <div style={{ marginBottom: 10, padding: '10px 12px', border: '1px solid #334155', borderRadius: 10, background: '#0f172a' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center', marginBottom: 8 }}>
            {(dslResult.conditions || []).map((c, idx) => (
              <span key={idx} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '3px 8px', borderRadius: 999, background: '#1e293b', border: '1px solid #334155', color: '#e2e8f0', fontSize: 12 }}>
                {chipLabel(c)}
                <button onClick={() => removeChip(idx)} style={{ background: 'transparent', border: 'none', color: '#94a3b8', cursor: 'pointer', padding: 0 }}>✕</button>
              </span>
            ))}
            <button onClick={clearDsl} style={{ fontSize: 12 }}>Clear all</button>
          </div>
          {deepSearchPending ? (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center', justifyContent: 'flex-end' }}>
              <button onClick={() => { setAdvancedOpen(true); if (dslSearchInputRef.current) dslSearchInputRef.current.focus(); }}>Refine search</button>
            </div>
          ) : (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center' }}>
              <span style={{ color: '#e2e8f0', fontWeight: 600 }}>
                {dslResult.timed_out ? '—' : `${dslResult.count_display || '0'} matching IOCs`}
              </span>
              {dslResult.exact_count == null && !dslResult.timed_out && dslResult.count_display && String(dslResult.count_display).includes('+') ? (
                <span style={{ color: '#94a3b8', fontSize: 12 }}>Showing the latest {pageSize} · More results exist. Refine the search or export all matching IOCs.</span>
              ) : null}
              <div style={{ marginLeft: 'auto', display: 'flex', gap: 8, alignItems: 'center' }}>
                <button onClick={dslPrevPage} disabled={dslCursorStack.length === 0 || dslLoading}>Prev</button>
                <button onClick={dslNextPage} disabled={!dslResult.has_more || dslLoading}>Next</button>
                <button onClick={() => { setAdvancedOpen(true); if (dslSearchInputRef.current) dslSearchInputRef.current.focus(); }}>Refine search</button>
                <button onClick={() => { setExportScope('all'); setExportModalOpen(true); }} disabled={exportBusy}>Export matching IOCs</button>
              </div>
            </div>
          )}
          {!deepSearchPending && (dslResult.warnings || []).map((w, i) => (
            <div key={i} style={{ marginTop: 6, color: '#fbbf24', fontSize: 12 }}>{w}</div>
          ))}
        </div>
      )}

      {exportModalOpen && (
        <ModalOverlay onClose={() => { if (!exportBusy) setExportModalOpen(false); }}>
          <h3 style={{ marginTop: 0 }}>Export matching IOCs</h3>
          <div style={{ marginBottom: 10 }}>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>Query</div>
            <code style={{ display: 'block', padding: 8, background: '#0b1120', borderRadius: 8, color: '#7dd3fc', fontSize: 12, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{dslResult?.normalized_query || appliedQuery}</code>
          </div>
          <div style={{ marginBottom: 10, fontSize: 13, color: '#cbd5e1' }}>
            Estimated records: <b>{dslResult ? (dslResult.count_display || 'Calculating…') : 'Calculating…'}</b>
          </div>
          <div style={{ marginBottom: 10 }}>
            <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>Format</div>
            <label style={{ marginRight: 14, color: '#e2e8f0', fontSize: 13 }}><input type="radio" checked={exportFormat === 'csv'} onChange={() => setExportFormat('csv')} /> CSV</label>
            <label style={{ color: '#e2e8f0', fontSize: 13 }}><input type="radio" checked={exportFormat === 'csv_gz'} onChange={() => setExportFormat('csv_gz')} /> Compressed CSV (.csv.gz)</label>
          </div>
          <div style={{ marginBottom: 10 }}>
            <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>Columns</div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 4 }}>
              {EXPORT_COLUMN_OPTIONS.map((col) => (
                <label key={col.key} style={{ color: '#e2e8f0', fontSize: 13 }}>
                  <input
                    type="checkbox"
                    checked={exportColumns.includes(col.key)}
                    onChange={(e) => setExportColumns((cols) => e.target.checked ? [...cols, col.key] : cols.filter((k) => k !== col.key))}
                  /> {col.label}
                </label>
              ))}
            </div>
          </div>
          <div style={{ marginBottom: 14 }}>
            <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>Export scope</div>
            <label style={{ marginRight: 14, color: '#e2e8f0', fontSize: 13 }}><input type="radio" checked={exportScope === 'all'} onChange={() => setExportScope('all')} /> All matching IOCs</label>
            <label style={{ color: '#e2e8f0', fontSize: 13 }}><input type="radio" checked={exportScope === 'preview'} onChange={() => setExportScope('preview')} /> Latest {pageSize > 0 ? 2000 : 2000} preview records</label>
          </div>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button onClick={() => setExportModalOpen(false)} disabled={exportBusy}>Cancel</button>
            <button type="button" className={buttonClassName({ variant: 'primary' })} onClick={createExport} disabled={exportBusy || exportColumns.length === 0}>{exportBusy ? 'Creating…' : 'Create Export'}</button>
          </div>
        </ModalOverlay>
      )}

      {showIocListResultChrome && (
      <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: 10, marginBottom: 10, padding: '10px 12px', border: '1px solid #334155', borderRadius: 10, background: '#0f172a' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <label style={{ fontSize: 14, color: '#cbd5e1' }}>Page size:</label>
          <select
            value={pageSize}
            onChange={(e) => {
              const nextSize = Number(e.target.value);
              setPageSize(nextSize);
              setPage(1);
            }}
            style={{ padding: '6px 8px', borderRadius: 8, border: '1px solid #334155', fontWeight: 600, background: '#111827', color: '#e2e8f0' }}
          >
            {[25, 50, 100].map((n) => (
              <option key={n} value={n}>{n}</option>
            ))}
          </select>
        </div>
        <div style={{ fontSize: 15, fontWeight: 600, color: '#e2e8f0' }}>
          {deepSearchReady
            ? (isFiniteExactMatchCount(deepResult?.match_count)
              ? `${Number(deepResult.match_count).toLocaleString('en-US')} matching IOCs`
              : '')
            : dslActive
              ? (dslResult?.timed_out ? '' : `${dslResult?.count_display || '0'} matching IOCs`)
              : paginationLabel}
        </div>
      </div>
      )}

      {showIocListResultChrome && canWrite && (isAllMatching || selectedCount > 0) && (
        <div style={{
          marginBottom: 10,
          padding: '10px 12px',
          border: '1px solid #334155',
          borderRadius: 10,
          background: '#0f172a',
          display: 'flex',
          flexWrap: 'wrap',
          gap: 8,
          alignItems: 'center'
        }}>
          <span style={{ color: '#e2e8f0', fontWeight: 600, fontSize: 13 }}>
            {isAllMatching
              ? formatAllMatchingSelectionLabel(allMatchingCount)
              : formatPageSelectionLabel(selectedCount)}
            {!isAllMatching && selectedCount >= BULK_TRIAGE_MAX ? ` (max ${BULK_TRIAGE_MAX})` : ''}
          </span>
          {!isAllMatching && pageSel.all && boundQueryWidePreview?.status === QUERY_WIDE_PREVIEW_LOADING ? (
            <span style={{ color: '#94a3b8', fontSize: 13 }}>{formatQueryWidePreviewLoadingLabel()}</span>
          ) : null}
          {offerSelectAllMatching && !isAllMatching ? (
            <button
              type="button"
              className={buttonClassName({ size: 'compact', variant: 'ghost' })}
              onClick={selectAllMatching}
            >
              {formatSelectAllMatchingActionLabel(exactMatchCount)}
            </button>
          ) : null}
          {!isAllMatching && pageSel.all && (
            boundQueryWidePreview?.status === QUERY_WIDE_PREVIEW_ERROR
            || boundQueryWidePreview?.status === QUERY_WIDE_PREVIEW_UNSUPPORTED
          ) ? (
            <>
              <span style={{ color: '#fbbf24', fontSize: 12 }}>
                {boundQueryWidePreview.error || 'Could not resolve the exact matching count.'}
              </span>
              {boundQueryWidePreview.status === QUERY_WIDE_PREVIEW_ERROR ? (
                <button
                  type="button"
                  className={buttonClassName({ size: 'compact', variant: 'ghost' })}
                  onClick={retryQueryWidePreview}
                >
                  Retry
                </button>
              ) : null}
            </>
          ) : null}
          <button type="button" className={buttonClassName({ size: 'compact' })} onClick={() => openBulkModal('tag')}>Add tag</button>
          <button type="button" className={buttonClassName({ size: 'compact' })} onClick={() => openBulkModal('classification')}>Add classification</button>
          <button type="button" className={buttonClassName({ size: 'compact' })} onClick={() => openBulkModal('suppress')}>Suppress</button>
          <button type="button" className={buttonClassName({ size: 'compact', variant: 'danger' })} onClick={() => openBulkModal('expire')}>Expire</button>
          <button type="button" className={buttonClassName({ size: 'compact', variant: 'ghost' })} onClick={clearIocSelection}>Clear selection</button>
        </div>
      )}

      {showIocListResultChrome && (listLoading || listStatusText) && (
        <div style={{ marginBottom: 10, padding: 10, background: listLoading ? 'rgba(37,99,235,0.12)' : 'rgba(180,83,9,0.15)', border: `1px solid ${listLoading ? '#1d4ed8' : '#b45309'}`, borderRadius: 6, color: listLoading ? '#bfdbfe' : '#fcd34d' }}>
          {listLoading ? 'Query is running. Please wait while IOC results are being processed...' : listStatusText}
        </div>
      )}

      {showIocListResultChrome && !listLoading && !listStatusText && rows.length === 0 && (
        <div style={{ marginBottom: 10, padding: 10, background: '#0f172a', border: '1px solid #334155', borderRadius: 6, color: '#94a3b8' }}>
          {isSearchMode
            ? 'No matching IOC found across active, expired, and suppressed records.'
            : 'No IOC records found.'}
        </div>
      )}

      {showIocListResultChrome && (
      <div style={{ overflowX: 'auto', border: '1px solid #334155', borderRadius: 10 }}>
        <table className="ioc-table ioc-list-table" width="100%" cellPadding="10" style={{ borderCollapse: 'collapse', minWidth: 980, background: '#0f172a', tableLayout: 'fixed', fontSize: 13, fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace" }}>
          <colgroup>
            <col style={{ width: 44 }} />
            {canWrite ? <col style={{ width: columnWidths.select }} /> : null}
            <col className="ioc-list-col-secondary" style={{ width: columnWidths.index }} />
            <col style={{ width: columnWidths.ip }} />
            <col style={{ width: columnWidths.category }} />
            <col className="ioc-list-col-tertiary" style={{ width: columnWidths.classifications }} />
            <col style={{ width: columnWidths.status }} />
            <col style={{ width: columnWidths.source }} />
            <col className="ioc-list-col-secondary" style={{ width: columnWidths.confidence }} />
            <col className="ioc-list-col-tertiary" style={{ width: columnWidths.timestamp }} />
          </colgroup>
          <thead>
            <tr style={{ textAlign: 'left', borderBottom: '1px solid #334155', background: '#1f2937' }}>
              <th style={{ width: 44, textAlign: 'center', color: '#94a3b8' }} title="Watchlist" aria-label="Watchlist">★</th>
              {canWrite ? (
                <th style={{ width: columnWidths.select }}>
                  <input
                    type="checkbox"
                    aria-label="Select all IOCs on this page"
                    checked={isAllMatching || pageSel.all}
                    ref={(el) => { if (el) el.indeterminate = !isAllMatching && pageSel.some; }}
                    onChange={togglePageSelected}
                  />
                </th>
              ) : null}
              <th className="ioc-list-col-secondary" style={{ position: 'relative' }}>
                #
                <div onMouseDown={(e) => startResize('index', e)} style={{ position: 'absolute', top: 0, right: 0, width: 8, height: '100%', cursor: 'col-resize' }} />
              </th>
              <th onClick={() => nextSort('ip')} style={{ position: 'relative', cursor: 'pointer', userSelect: 'none' }}>IOC{sortIndicator('ip')}<div onMouseDown={(e) => startResize('ip', e)} style={{ position: 'absolute', top: 0, right: 0, width: 8, height: '100%', cursor: 'col-resize' }} /></th>
              <th onClick={() => nextSort('category')} style={{ position: 'relative', cursor: 'pointer', userSelect: 'none' }}>IOC Type{sortIndicator('category')}<div onMouseDown={(e) => startResize('category', e)} style={{ position: 'absolute', top: 0, right: 0, width: 8, height: '100%', cursor: 'col-resize' }} /></th>
              <th className="ioc-list-col-tertiary" style={{ position: 'relative' }}>Classifications<div onMouseDown={(e) => startResize('classifications', e)} style={{ position: 'absolute', top: 0, right: 0, width: 8, height: '100%', cursor: 'col-resize' }} /></th>
              <th onClick={() => nextSort('status')} style={{ position: 'relative', cursor: 'pointer', userSelect: 'none' }}>Status{sortIndicator('status')}<div onMouseDown={(e) => startResize('status', e)} style={{ position: 'absolute', top: 0, right: 0, width: 8, height: '100%', cursor: 'col-resize' }} /></th>
              <th onClick={() => nextSort('source')} style={{ position: 'relative', cursor: 'pointer', userSelect: 'none' }}>Source{sortIndicator('source')}<div onMouseDown={(e) => startResize('source', e)} style={{ position: 'absolute', top: 0, right: 0, width: 8, height: '100%', cursor: 'col-resize' }} /></th>
              <th className="ioc-list-col-secondary" onClick={() => nextSort('confidence')} style={{ position: 'relative', cursor: 'pointer', userSelect: 'none' }}>Confidence{sortIndicator('confidence')}<div onMouseDown={(e) => startResize('confidence', e)} style={{ position: 'absolute', top: 0, right: 0, width: 8, height: '100%', cursor: 'col-resize' }} /></th>
              <th className="ioc-list-col-tertiary" onClick={() => nextSort('timestamp')} style={{ position: 'relative', cursor: 'pointer', userSelect: 'none' }}>{IOC_LIST_TIMESTAMP_PRESENTATION.label}{sortIndicator('timestamp')}<div onMouseDown={(e) => startResize('timestamp', e)} style={{ position: 'absolute', top: 0, right: 0, width: 8, height: '100%', cursor: 'col-resize' }} /></th>
            </tr>
          </thead>
          <tbody>
            {sortedRows.map((r, idx) => {
              const obs = r.observable || r.ip;
              const obsType = r.observable_type || 'ip';
              const isSuppressed = suppressionIndex.has(suppressionKey(obs, obsType));
              const lifecycleStatus = String(r.lifecycle_status || r.status || 'active').toLowerCase();
              const sourceLabel = iocListSourceLabel(r);
              const sourceExtra = Number(r.display_source_extra || 0) || Math.max(0, Number(r.source_count || 0) - 1);
              const sourceBadgeColors = r.display_source_kind === 'none'
                ? null
                : resolveSourceBadgeStyle(sourceColorIndex, sourceLabel);
              const sourceBadgeInline = sourceBadgeColors
                ? { background: sourceBadgeColors.background, color: sourceBadgeColors.color, border: sourceBadgeColors.border }
                : undefined;
              const classVisible = normalizeVisibleClassifications(r.threat_classifications);
              const classExtra = classVisible.length - 1;
              const classTitle = classVisible.length
                ? classVisible.map((x) => x.label || formatThreatClassificationLabel(x.value)).join(', ')
                : 'Unknown';
              const rowId = parseIocRowId(r);
              const isSelected = rowId != null && (isAllMatching || activeSelectedIds.has(rowId));
              return (
              <tr key={`${obsType}:${obs}`} style={{ borderBottom: '1px solid #334155', background: isSelected ? 'rgba(37,99,235,0.12)' : undefined }}>
                <td style={{ textAlign: 'center' }}>
                  {rowId == null ? null : (
                    <WatchlistStarButton
                      watchlisted={watchlistStateFor(r)}
                      pending={wlPending.has(Number(r.id))}
                      onToggle={() => toggleWatchlist(r)}
                    />
                  )}
                </td>
                {canWrite ? (
                  <td>
                    <input
                      type="checkbox"
                      aria-label={`Select ${obs}`}
                      disabled={rowId == null}
                      checked={isSelected}
                      onChange={() => toggleRowSelected(rowId)}
                    />
                  </td>
                ) : null}
                <td className="ioc-list-col-secondary" style={{ fontWeight: 700, fontVariantNumeric: 'tabular-nums' }}>{(pagination.page - 1) * pagination.page_size + idx + 1}</td>
                <td title={obs} style={{ whiteSpace: 'normal', overflowWrap: 'anywhere', wordBreak: 'break-word', lineHeight: 1.35 }}>
                  <IocLink publicId={r.public_id}>{obs}</IocLink>
                  {isSuppressed ? (
                    <>
                      <span style={suppressionBadgeStyle('suppressed')}>Suppressed</span>
                      <span style={suppressionBadgeStyle('fp')}>False Positive</span>
                    </>
                  ) : null}
                  {Number(r.analyst_intelligence_count || 0) > 0 ? (
                    Number(r.supports_malicious_count || 0) > 0 ? (
                      <span style={{ display: 'inline-block', borderRadius: 999, padding: '2px 8px', fontSize: 11, fontWeight: 700, border: '1px solid #7f1d1d', background: 'rgba(220,38,38,0.14)', color: '#991b1b' }}>
                        Malicious ref: {r.supports_malicious_count}
                      </span>
                    ) : (
                      <span style={{ display: 'inline-block', borderRadius: 999, padding: '2px 8px', fontSize: 11, fontWeight: 600, border: '1px solid #475569', background: '#f1f5f9', color: '#334155' }}>
                        Refs: {r.analyst_intelligence_count}
                      </span>
                    )
                  ) : null}
                </td>
                <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{r.observable_type || 'ip'}</td>
                <td className="ioc-list-col-tertiary" title={classTitle} style={{ whiteSpace: 'normal', overflowWrap: 'anywhere', lineHeight: 1.35, fontSize: 12 }}>
                  {classVisible.length === 0
                    ? <span style={{ color: '#94a3b8' }}>Unknown</span>
                    : <>
                        <span>{classVisible[0].label || formatThreatClassificationLabel(classVisible[0].value)}</span>
                        {classExtra > 0 && (
                          <span style={{ marginLeft: 5, fontSize: 10, padding: '1px 5px', borderRadius: 999, background: '#1e293b', border: '1px solid #334155', color: '#94a3b8', verticalAlign: 'middle', display: 'inline-block' }}>
                            +{classExtra}
                          </span>
                        )}
                      </>
                  }
                </td>
                <td style={{ whiteSpace: 'nowrap' }}>
                  {iocStatusBadge(isSuppressed ? 'suppressed' : lifecycleStatus)}
                </td>
                <td title={sourceLabel} className="ioc-list-source-cell" style={{ whiteSpace: 'normal', overflowWrap: 'anywhere', wordBreak: 'break-word', lineHeight: 1.35 }}>
                  {sourceExtra > 0 ? (
                    <button type="button" className="ioc-list-source-link" onClick={() => openSourceDetails(r)} style={sourceBadgeInline}>
                      <span className="ioc-list-source-badge-text">{sourceLabel}</span>
                      <span className="ioc-list-source-extra"> +{sourceExtra}</span>
                    </button>
                  ) : (
                    <span className={r.display_source_kind === 'none' ? 'ioc-list-source-muted' : 'ioc-list-source-badge'} style={sourceBadgeInline}>{sourceLabel}</span>
                  )}
                </td>
                <td className="ioc-list-col-secondary"><span style={confidenceBadgeStyle((r.confidence_effective || (r.confidence_set && r.confidence_set[0])) || 'low')}>{(r.confidence_effective || (r.confidence_set && r.confidence_set[0])) || 'low'}</span></td>
                <td className="ioc-list-col-tertiary" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', fontVariantNumeric: 'tabular-nums' }}>{formatUserDateTime(resolveIocListTimestamp(r))}</td>
              </tr>
            );})}
          </tbody>
        </table>
      </div>
      )}

      {showIocListResultChrome && !dslActive && (
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 12 }}>
          <button style={{ minWidth: 92, fontWeight: 600 }} disabled={!iocListPagination.canGoPrevious} onClick={iocListPagination.goPrevious}>Previous</button>
          <button
            style={{ minWidth: 92, fontWeight: 600 }}
            disabled={!iocListPagination.canGoNext}
            onClick={iocListPagination.goNext}
          >
            Next
          </button>
        </div>
      )}

      {detailObservable && (
        <div style={{ marginTop: 14, border: '1px solid #334155', borderRadius: 10, padding: 12, background: '#0f172a' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
            <b>Sources for {detailObservable}</b>
            <button onClick={() => { setDetailObservable(''); setDetailType(''); setDetailSources([]); }}>Close</button>
          </div>
          {detailLoading ? <div>Loading...</div> : (
            <table width="100%" cellPadding="8" style={{ borderCollapse: 'collapse', fontSize: 13, background: '#0f172a', color: '#e2e8f0' }}>
              <thead>
                <tr style={{ textAlign: 'left', borderBottom: '1px solid #334155', background: '#111827' }}>
                  <th>Source</th><th>URL</th><th>Confidence</th><th>Category</th><th>Reported At</th>
                </tr>
              </thead>
              <tbody>
                {detailSources.map((s) => (
                  <tr key={s.id} style={{ borderBottom: '1px solid #334155' }}>
                    <td><SourceBadge index={sourceColorIndex} label={s.source_name} /></td>
                    <td style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: 260 }}>{s.source_url || '-'}</td>
                    <td>{s.confidence || '-'}</td>
                    <td>{s.category || '-'}</td>
                    <td>{formatUserDateTime(s.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
      <BulkActionConfirmModal
        open={Boolean(bulkModal)}
        title={
          isAllMatching
            ? formatQueryWideConfirmTitle(bulkModal, allMatchingCount)
            : bulkModal === 'tag' ? `Add tag to ${selectedCount} IOC${selectedCount === 1 ? '' : 's'}`
              : bulkModal === 'classification' ? `Add classification to ${selectedCount} IOC${selectedCount === 1 ? '' : 's'}`
                : bulkModal === 'suppress' ? `Suppress ${selectedCount} IOC${selectedCount === 1 ? '' : 's'}`
                  : bulkModal === 'expire' ? `Expire ${selectedCount} IOC${selectedCount === 1 ? '' : 's'}`
                    : 'Bulk action'
        }
        description={
          isAllMatching
            ? formatQueryWideConfirmDescription(bulkModal, pageIds.length)
            : bulkModal === 'tag' || bulkModal === 'classification'
              ? 'This applies only to the IOCs you selected on this page. It does not apply to all search matches.'
              : 'This applies only to the IOCs you selected on this page. It does not apply to all search matches. A reason is required and will be written to the audit log.'
        }
        confirmLabel={
          isAllMatching
            ? formatQueryWideConfirmButton(bulkModal, allMatchingCount)
            : bulkModal === 'tag' ? 'Add tag'
              : bulkModal === 'classification' ? 'Add classification'
                : bulkModal === 'suppress' ? 'Suppress'
                  : 'Expire'
        }
        loading={bulkBusy}
        error={bulkError}
        reason={bulkReason}
        onReasonChange={setBulkReason}
        onCancel={closeBulkModal}
        onConfirm={() => confirmBulkAction().catch(() => {})}
        requireReason={bulkModal === 'suppress' || bulkModal === 'expire'}
        confirmDisabled={bulkConfirmDisabled({
          requireReason: bulkModal === 'suppress' || bulkModal === 'expire',
          reason: bulkReason,
          requireChoice: bulkModal === 'tag' || bulkModal === 'classification',
          choice: bulkModal === 'tag' ? bulkTagId : bulkClassSlug
        })}
        extraContent={
          <>
            {bulkModal === 'tag' ? (
              <label style={{ display: 'grid', gap: 6, marginBottom: 12 }}>
                <span style={{ color: '#94a3b8', fontSize: 13 }}>Tag</span>
                <select
                  value={bulkTagId}
                  onChange={(e) => setBulkTagId(e.target.value)}
                  style={{ padding: '8px 10px', borderRadius: 6, border: '1px solid #475569', background: '#0f172a', color: '#e2e8f0' }}
                >
                  <option value="">Select a tag…</option>
                  {bulkTagOptions.map((t) => (
                    <option key={t.id} value={t.id}>{t.name}</option>
                  ))}
                </select>
              </label>
            ) : bulkModal === 'classification' ? (
              <label style={{ display: 'grid', gap: 6, marginBottom: 12 }}>
                <span style={{ color: '#94a3b8', fontSize: 13 }}>Classification</span>
                <select
                  value={bulkClassSlug}
                  onChange={(e) => setBulkClassSlug(e.target.value)}
                  style={{ padding: '8px 10px', borderRadius: 6, border: '1px solid #475569', background: '#0f172a', color: '#e2e8f0' }}
                >
                  <option value="">Select a classification…</option>
                  {bulkClassOptions.map((c) => (
                    <option key={c.value} value={c.value}>{c.label || c.value}</option>
                  ))}
                </select>
              </label>
            ) : null}
            {isAllMatching ? (
              <div style={{ marginBottom: 12 }}>
                <div style={{
                  padding: '10px 12px',
                  borderRadius: 8,
                  border: '1px solid #475569',
                  background: '#020617',
                  color: '#e2e8f0',
                  fontFamily: "'JetBrains Mono', 'SFMono-Regular', Consolas, monospace",
                  fontSize: 13,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word'
                }}>
                  {queryWideQuery}
                </div>
                <div style={{ marginTop: 8, color: '#cbd5e1', fontSize: 13 }}>
                  Matching IOCs: {Number(allMatchingCount || 0).toLocaleString('en-US')}
                </div>
              </div>
            ) : null}
          </>
        }
      />
      </section>
    </AppShell>
  );
}

function LegacyIOCDetailsRedirect() {
  const { type, observable } = useParams();
  const navigate = useNavigate();

  useEffect(() => {
    let active = true;
    async function resolveAndRedirect() {
      try {
        const decodedType = decodeURIComponent(type || 'ip');
        const decodedObservable = decodeURIComponent(observable || '');
        if (!decodedObservable) {
          navigate('/ioc', { replace: true });
          return;
        }
        const res = await api.get('/ioc/details/resolve', { params: { type: decodedType, observable: decodedObservable } });
        const resolvedPublicId = String(res.data?.public_id || '').trim();
        if (active && resolvedPublicId) {
          navigate(`/ioc/details/${resolvedPublicId}`, { replace: true });
        } else if (active) {
          navigate('/ioc', { replace: true });
        }
      } catch {
        if (active) navigate('/ioc', { replace: true });
      }
    }
    resolveAndRedirect().catch(() => {});
    return () => { active = false; };
  }, [type, observable, navigate]);

  return (
    <AppShell>
      <section style={{ border: '1px solid #334155', borderRadius: 12, background: '#111827', padding: 16, color: '#94a3b8' }}>
        <div>Redirecting to IOC details...</div>
      </section>
    </AppShell>
  );
}

function isVtNotIndexedPayload(data) {
  return data?.status === 'not_found' && data?.is_error === false;
}

function VirusTotalEnrichmentCard({ iocId, active = true, compact = false, onSnapshot }) {
  const [state, setState] = useState({ status: 'loading', summary: null, message: '', fetchedAt: null, expiresAt: null });
  const [open, setOpen] = useState(true);
  const [showDetails, setShowDetails] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const [showAllOutgoing, setShowAllOutgoing] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [hasLoaded, setHasLoaded] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);

  const load = useCallback(async () => {
    if (!iocId || !active) return;
    setState((s) => ({ ...s, status: 'loading' }));
    try {
      const { data } = await api.get(`/ioc/${iocId}/enrichments/virustotal`);
      if (data?.status === 'api_key_missing') return setState({ status: 'api_key_missing', summary: null, message: 'VirusTotal API key is not configured.', fetchedAt: null, expiresAt: null });
      if (isVtNotIndexedPayload(data)) {
        setHasLoaded(true);
        return setState({
          status: 'vt_not_indexed',
          summary: null,
          // Backend builds the type-aware message; keep a generic fallback only.
          message: data.message || 'VirusTotal has no report for this indicator yet. The indicator may not have been submitted or indexed.',
          fetchedAt: data.fetched_at || null,
          expiresAt: data.expires_at || null
        });
      }
      if (data?.status === 'not_found') return setState({ status: 'not_found', summary: null, message: 'VirusTotal enrichment has not been run yet.', fetchedAt: null, expiresAt: null });
      setHasLoaded(true);
      return setState({ status: 'success', summary: data?.summary || null, message: '', fetchedAt: data?.fetched_at || null, expiresAt: data?.expires_at || null });
    } catch {
      setHasLoaded(true);
      setState({ status: 'error', summary: null, message: 'VirusTotal enrichment failed.', fetchedAt: null, expiresAt: null });
    }
  }, [iocId, active]);

  useEffect(() => {
    if (!active) return;
    load().catch(() => {});
  }, [load, active]);

  async function refresh() {
    setRefreshing(true);
    try {
      const { data } = await api.post(`/ioc/${iocId}/enrichments/virustotal/refresh`);
      setOpen(true);
      if (isVtNotIndexedPayload(data)) {
        setHasLoaded(true);
        setState({
          status: 'vt_not_indexed',
          summary: null,
          // Backend builds the type-aware message; keep a generic fallback only.
          message: data.message || 'VirusTotal has no report for this indicator yet. The indicator may not have been submitted or indexed.',
          fetchedAt: data.fetched_at || null,
          expiresAt: data.expires_at || null
        });
        return;
      }
      setState({ status: 'success', summary: data?.summary || null, message: '', fetchedAt: data?.fetched_at || null, expiresAt: data?.expires_at || null });
    } catch (err) {
      const msg = err?.response?.status === 429
        ? 'VirusTotal rate limit reached. Try again later.'
        : (err?.response?.data?.message || 'VirusTotal enrichment failed.');
      setState({ status: 'error', summary: null, message: msg, fetchedAt: null, expiresAt: null });
    } finally { setRefreshing(false); }
  }

  const s = state.summary || {};
  const vtGuiHref = virusTotalGuiHref(s);
  const stats = s.stats || {};
  const detected = Number(s?.detection_ratio?.detected || 0);
  const total = Number(s?.detection_ratio?.total || 0);
  const severityDetected = detected > 0;
  const vendorResults = Array.isArray(s.vendor_results) ? s.vendor_results : [];
  const topDetections = (vendorResults.length ? vendorResults.filter((v) => v.category === 'malicious' || v.category === 'suspicious').slice(0, 5) : (Array.isArray(s.top_engines) ? s.top_engines : []));
  const isUrlIoc = String(s.ioc_type || '').toLowerCase() === 'url';
  const webAnalysis = isUrlIoc && hasUsefulWebAnalysis(s.web_analysis) ? s.web_analysis : null;
  const redirectChain = webAnalysis ? normalizeRedirectChainView(webAnalysis.redirection_chain) : null;
  const outgoingView = webAnalysis
    ? normalizeOutgoingLinksView(webAnalysis.outgoing_links, showAllOutgoing ? 50 : undefined)
    : null;

  const chip = (label, value, c) => <span key={label} style={{ padding:'6px 10px', borderRadius:999, border:`1px solid ${c.b}`, background:c.bg, color:c.t, fontSize:12 }}>{label}: <b>{value}</b></span>;

  const hasDetails = state.status === 'success';
  const cardShellStyle = compact
    ? { marginBottom: 0, padding: 12, border: '1px solid #334155', borderRadius: 10, background: '#0b1220' }
    : { marginBottom: 14, padding: 14, border: '1px solid #334155', borderRadius: 12, background: '#0f172a' };
  const compactCardStyle = { marginBottom: compact ? 0 : 14, padding: '10px 12px', border: '1px solid #334155', borderRadius: 10, background: '#0b1220', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' };

  useEffect(() => {
    if (!onSnapshot) return;
    const s = state.summary || {};
    const stats = s.stats || {};
    onSnapshot({
      status: state.status,
      malicious: stats.malicious ?? 0,
      suspicious: stats.suspicious ?? 0,
      detected: Number(s?.detection_ratio?.detected || 0),
      total: Number(s?.detection_ratio?.total || 0),
      stats
    });
  }, [state, onSnapshot]);

  if (!active && !hasLoaded) return null;

  if (!hasDetails) {
    if (state.status === 'loading') return <div style={compactCardStyle}><span style={{ color:'#94a3b8', fontSize:13 }}>Loading VirusTotal enrichment...</span></div>;
    if (state.status === 'not_found') return <div style={compactCardStyle}><span style={{ color:'#cbd5e1', fontSize:13 }}>VirusTotal enrichment has not been run yet.</span><button onClick={() => refresh().catch(()=>{})} disabled={refreshing}>{refreshing ? 'Running VirusTotal enrichment...' : 'Enrich with VirusTotal'}</button></div>;
    if (state.status === 'vt_not_indexed') {
      return (
        <div style={{ ...compactCardStyle, borderColor: '#334155', background: '#0f172a' }}>
          <span style={{ color: '#94a3b8', fontSize: 13, lineHeight: 1.5, flex: 1 }}>
            {state.message || 'VirusTotal has no report for this indicator yet. The indicator may not have been submitted or indexed.'}
          </span>
          <button onClick={() => refresh().catch(() => {})} disabled={refreshing}>
            {refreshing ? 'Checking VirusTotal…' : 'Check again'}
          </button>
        </div>
      );
    }
    if (state.status === 'api_key_missing') return <div style={{ ...compactCardStyle, borderColor:'#92400e' }}><span style={{ color:'#fcd34d', fontSize:13 }}>VirusTotal API key is not configured.</span><Link to="/administration/enrichment-providers" style={{ color:'#93c5fd', fontSize:13 }}>Configure in Administration</Link></div>;
    return <div style={{ ...compactCardStyle, borderColor:'#7f1d1d' }}><span style={{ color:'#fca5a5', fontSize:13 }}>{state.message || 'VirusTotal enrichment failed.'}</span><button onClick={() => refresh().catch(()=>{})} disabled={refreshing}>{refreshing ? 'Running VirusTotal enrichment...' : 'Retry'}</button></div>;
  }

  async function copyContentSha() {
    const full = webAnalysis?.content_sha256;
    if (!full) return;
    const result = await copyTextToClipboard(full);
    if (result.ok) {
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 2000);
    }
  }

  const webFieldLabel = { color: '#94a3b8', fontSize: 11, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.04em', marginBottom: 4 };
  const webFieldValue = { color: '#e2e8f0', fontSize: 13, overflowWrap: 'anywhere', wordBreak: 'break-word' };

  return <div style={cardShellStyle}>
    <div style={{ display:'flex', justifyContent:'space-between', alignItems:'flex-start', gap:10 }}>
      <div>
        <div style={{ fontWeight:700, color:'#e2e8f0' }}>VirusTotal{compact ? '' : ' Intelligence'} <span style={{ marginLeft:8, border:'1px solid #1d4ed8', color:'#93c5fd', borderRadius:999, padding:'2px 8px', fontSize:11 }}>VirusTotal</span></div>
        {!compact ? <div style={{ color:'#94a3b8', fontSize:12, marginTop:4 }}>External reputation and analysis summary</div> : null}
      </div>
      <button onClick={() => setOpen((v) => !v)} style={{ padding:'6px 10px' }}>{open ? 'Collapse' : 'Expand'}</button>
    </div>

    {open ? <>
      <div style={{ display:'grid', gridTemplateColumns: compact ? '1fr' : '1.2fr 1fr', gap:12, marginTop:12 }}>
        <div style={{ border:'1px solid #334155', borderRadius:10, padding:12, background:'#0b1220' }}>
          <div style={{ fontSize: compact ? 24 : 30, fontWeight:800 }}>{detected} / {total}</div>
          <div style={{ color:'#94a3b8', fontSize:12 }}>engines flagged this IOC</div>
          <div style={{ marginTop:8, display:'inline-block', border:'1px solid #475569', borderRadius:999, padding:'3px 10px', fontSize:12, color: severityDetected ? '#fca5a5' : '#86efac' }}>{severityDetected ? 'Detected' : 'No detections'}</div>
        </div>
        <div style={{ border:'1px solid #334155', borderRadius:10, padding:12, background:'#0b1220' }}>
          <div style={{ display:'flex', gap:6, flexWrap:'wrap' }}>
            {chip('Malicious', stats.malicious ?? 0, { bg:'rgba(220,38,38,.14)', b:'#7f1d1d', t:'#fca5a5' })}
            {chip('Suspicious', stats.suspicious ?? 0, { bg:'rgba(217,119,6,.14)', b:'#92400e', t:'#fcd34d' })}
            {chip('Harmless', stats.harmless ?? 0, { bg:'rgba(22,163,74,.14)', b:'#166534', t:'#86efac' })}
            {chip('Undetected', stats.undetected ?? 0, { bg:'rgba(71,85,105,.18)', b:'#475569', t:'#cbd5e1' })}
          </div>
          <div style={{ marginTop:10, fontSize:12, color:'#94a3b8' }}>Last analysis: {formatUserDateTime(s.last_analysis_date)} · Fetched: {formatUserDateTime(state.fetchedAt)}</div>
        </div>
      </div>

      {webAnalysis ? (
        <div style={{ marginTop: 12, border: '1px solid #334155', borderRadius: 10, overflow: 'hidden', background: '#0b1220' }}>
          <div style={{ padding: 10, background: '#111827', borderBottom: '1px solid #334155', fontWeight: 700, color: '#e2e8f0' }}>Web Analysis</div>
          <div style={{ padding: 12, display: 'grid', gap: 14 }}>
            {webAnalysis.targeted_brand?.value ? (
              <div>
                <div style={webFieldLabel}>Targeted Brand</div>
                <div style={{ ...webFieldValue, fontSize: 16, fontWeight: 700 }}>{webAnalysis.targeted_brand.value}</div>
                {webAnalysis.targeted_brand.source ? (
                  <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 2 }}>Source: {webAnalysis.targeted_brand.source}</div>
                ) : null}
              </div>
            ) : null}

            {Array.isArray(webAnalysis.behavior_tags) && webAnalysis.behavior_tags.length ? (
              <div>
                <div style={webFieldLabel}>Behavior</div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {webAnalysis.behavior_tags.map((tag) => (
                    <span
                      key={tag}
                      title={tag}
                      style={{
                        padding: '4px 10px',
                        borderRadius: 999,
                        border: '1px solid #475569',
                        background: 'rgba(71,85,105,.18)',
                        color: '#cbd5e1',
                        fontSize: 12
                      }}
                    >
                      {formatBehaviorTagLabel(tag)}
                    </span>
                  ))}
                </div>
              </div>
            ) : null}

            {webAnalysis.http && (webAnalysis.http.status_code != null || webAnalysis.http.server || webAnalysis.http.content_length != null) ? (
              <div>
                <div style={webFieldLabel}>HTTP</div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                  {webAnalysis.http.status_code != null ? (
                    <span style={{ ...webFieldValue, fontWeight: 700 }}>{formatHttpStatusLabel(webAnalysis.http.status_code)}</span>
                  ) : null}
                  {webAnalysis.http.server ? (
                    <span style={{ color: '#94a3b8', fontSize: 13 }}>{webAnalysis.http.server}</span>
                  ) : null}
                  {webAnalysis.http.content_length != null ? (
                    <span
                      title={`${webAnalysis.http.content_length} bytes`}
                      style={{ color: '#94a3b8', fontSize: 13 }}
                    >
                      {formatContentLengthLabel(webAnalysis.http.content_length)}
                    </span>
                  ) : null}
                </div>
              </div>
            ) : null}

            {webAnalysis.content_sha256 ? (
              <div>
                <div style={webFieldLabel}>Content SHA256</div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <code
                    title={webAnalysis.content_sha256}
                    style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12, color: '#e2e8f0', overflowWrap: 'anywhere' }}
                  >
                    {shortenContentSha256(webAnalysis.content_sha256)}
                  </code>
                  <button type="button" onClick={() => copyContentSha().catch(() => {})} style={{ padding: '4px 8px', fontSize: 12 }}>
                    {copiedSha ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>
            ) : null}

            {redirectChain && redirectChain.items.length ? (
              <div>
                <div style={webFieldLabel}>Redirect Chain</div>
                <div style={{ display: 'grid', gap: 4 }}>
                  {redirectChain.items.map((url, idx) => {
                    // Untrusted VT redirect URLs: plain selectable text only — never <a href>.
                    const row = webAnalysisUntrustedUrlDisplay(url);
                    return (
                      <div key={`${idx}-${url}`}>
                        {idx > 0 ? <div style={{ color: '#64748b', fontSize: 12, paddingLeft: 4 }}>↓</div> : null}
                        <span title={row.title} style={row.style}>{row.text}</span>
                      </div>
                    );
                  })}
                  {redirectChain.truncated || redirectChain.total_count > redirectChain.items.length ? (
                    <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 4 }}>
                      + {Math.max(0, redirectChain.total_count - redirectChain.items.length)} more
                    </div>
                  ) : null}
                </div>
              </div>
            ) : null}

            {outgoingView && outgoingView.preview.length ? (
              <div>
                <div style={webFieldLabel}>Outgoing Links</div>
                <div style={{ display: 'grid', gap: 6 }}>
                  {outgoingView.preview.map((url) => {
                    // Untrusted VT outgoing URLs: plain selectable text only — never <a href>.
                    const row = webAnalysisUntrustedUrlDisplay(url, { maxLen: 96 });
                    return (
                      <span key={url} title={row.title} style={row.style}>{row.text}</span>
                    );
                  })}
                  {!showAllOutgoing && outgoingView.remaining > 0 ? (
                    <button type="button" onClick={() => setShowAllOutgoing(true)} style={{ justifySelf: 'start', padding: '4px 8px', fontSize: 12 }}>
                      + {outgoingView.remaining} more
                    </button>
                  ) : null}
                  {showAllOutgoing && outgoingView.total_count > outgoingView.preview.length ? (
                    <div style={{ color: '#94a3b8', fontSize: 12 }}>
                      Showing {outgoingView.preview.length} of {outgoingView.total_count}
                    </div>
                  ) : null}
                </div>
              </div>
            ) : null}

            {Array.isArray(webAnalysis.categories) && webAnalysis.categories.length ? (
              <div>
                <div style={webFieldLabel}>Categories</div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {webAnalysis.categories.map((cat) => (
                    <span
                      key={cat}
                      style={{
                        padding: '3px 8px',
                        borderRadius: 999,
                        border: '1px solid #334155',
                        background: '#111827',
                        color: '#cbd5e1',
                        fontSize: 12
                      }}
                    >
                      {cat}
                    </span>
                  ))}
                </div>
              </div>
            ) : null}

            {webAnalysis.times_submitted != null ? (
              <div>
                <div style={webFieldLabel}>Times Submitted</div>
                <div style={webFieldValue}>{webAnalysis.times_submitted}</div>
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      {(!compact || showDetails) ? (
      <div style={{ marginTop:12, border:'1px solid #334155', borderRadius:10, overflow:'hidden' }}>
        <div style={{ padding:10, background:'#111827', borderBottom:'1px solid #334155', fontWeight:700 }}>Top detections</div>
        {topDetections.length ? <table width='100%' cellPadding='8' style={{ borderCollapse:'collapse', fontSize:13 }}><thead><tr style={{ textAlign:'left', background:'#0b1220' }}><th>Engine</th><th>Category</th><th>Result</th></tr></thead><tbody>{topDetections.map((r, i)=><tr key={`${r.engine}-${i}`} style={{ borderTop:'1px solid #334155' }}><td>{r.engine}</td><td>{r.category || '-'}</td><td style={{ whiteSpace:'normal', overflowWrap:'anywhere' }}>{r.result || '-'}</td></tr>)}</tbody></table> : <div style={{ padding:10, color:'#94a3b8' }}>Top detections are not available for this IOC.</div>}
      </div>
      ) : compact ? <div style={{ marginTop: 8 }}><button onClick={() => setShowDetails(true)}>Expand vendor results</button></div> : null}

      {showDetails && vendorResults.length > 5 ? <div style={{ marginTop:8 }}><button onClick={() => setShowAll((v) => !v)}>{showAll ? 'Hide vendor results' : 'Show all vendor results'}</button></div> : null}
      {(showDetails || !compact) && showAll ? <div style={{ marginTop:8, border:'1px solid #334155', borderRadius:10, maxHeight:260, overflow:'auto' }}><div style={{ padding:10, background:'#111827', borderBottom:'1px solid #334155', fontWeight:700 }}>Security vendors' analysis</div><table width='100%' cellPadding='8' style={{ borderCollapse:'collapse', fontSize:12 }}><thead><tr style={{ textAlign:'left', background:'#0b1220' }}><th>Vendor</th><th>Category</th><th>Result</th><th>Method</th></tr></thead><tbody>{vendorResults.map((r, i)=><tr key={`${r.engine}-${i}`} style={{ borderTop:'1px solid #334155' }}><td>{r.engine}</td><td>{r.category || '-'}</td><td style={{ maxWidth:360, whiteSpace:'nowrap', overflow:'hidden', textOverflow:'ellipsis' }}>{r.result || '-'}</td><td>{r.method || '-'}</td></tr>)}</tbody></table></div> : null}

      <div style={{ display:'flex', justifyContent:'flex-end', gap:8, marginTop:10, flexWrap:'wrap' }}>
        <button onClick={() => refresh().catch(()=>{})} disabled={refreshing}>{refreshing ? 'Refreshing...' : 'Refresh'}</button>
        {vtGuiHref ? <a href={vtGuiHref} target='_blank' rel='noopener noreferrer' style={{ padding:'7px 10px', border:'1px solid #334155', borderRadius:8, textDecoration:'none', color:'#93c5fd' }}>Open in VirusTotal</a> : null}
      </div>
    </> : null}
  </div>;
}

function isIpEnrichmentEligible(iocValue, iocType) {
  return getIpEnrichmentEligibility(iocValue, iocType);
}

function isAbuseIpdbEligible(iocValue, iocType) {
  return getAbuseIpdbEligibility(iocValue, iocType);
}

function AbuseIpdbTargetNote({ observable, ip }) {
  return (
    <div style={{ marginTop: 8, padding: 10, borderRadius: 8, border: '1px solid #334155', background: '#0b1220', fontSize: 12, minWidth: 0 }}>
      <div style={{ color: '#94a3b8' }}>Observed: <span style={{ color: '#e2e8f0', overflowWrap: 'anywhere' }}>{observable || '-'}</span></div>
      <div style={{ color: '#94a3b8', marginTop: 4 }}>Parsed IP: <span style={{ color: '#e2e8f0', fontWeight: 600 }}>{ip || '-'}</span></div>
    </div>
  );
}

function abuseIpdbRiskMeta(label) {
  const l = String(label || '').toLowerCase();
  if (l === 'high') return { text: 'High', border: '#7f1d1d', bg: 'rgba(220,38,38,0.14)', color: '#fca5a5' };
  if (l === 'suspicious') return { text: 'Suspicious', border: '#b45309', bg: 'rgba(217,119,6,0.14)', color: '#fcd34d' };
  if (l === 'low') return { text: 'Low', border: '#1d4ed8', bg: 'rgba(37,99,235,0.14)', color: '#93c5fd' };
  if (l === 'clean') return { text: 'Clean / No reports', border: '#166534', bg: 'rgba(22,163,74,0.14)', color: '#86efac' };
  return { text: 'Unknown', border: '#475569', bg: 'rgba(71,85,105,0.18)', color: '#94a3b8' };
}

function AbuseIpdbEnrichmentCard({ iocId, iocValue, iocType, active = true, canRefresh = true, isAdmin = false, compact = false, onSnapshot }) {
  const target = useMemo(() => isAbuseIpdbEligible(iocValue, iocType), [iocValue, iocType]);
  if (!target.eligible || !target.ip) return null;

  const [state, setState] = useState({ status: 'loading', data: null, message: '' });
  const [refreshing, setRefreshing] = useState(false);
  const [hasLoaded, setHasLoaded] = useState(false);
  const ip = target.ip;

  const load = useCallback(async () => {
    if (!ip || !active) return;
    if (target.privateIp) {
      setHasLoaded(true);
      setState({ status: 'private_ip', data: null, message: 'AbuseIPDB only supports public IP reputation checks' });
      return;
    }
    setState((s) => ({ ...s, status: 'loading' }));
    try {
      const { data } = await api.get(`/enrichment/abuseipdb/ip/${encodeURIComponent(ip)}`);
      setHasLoaded(true);
      if (data?.provider_status === 'unsupported_private_ip') {
        setState({ status: 'private_ip', data, message: data?.message || 'AbuseIPDB only supports public IP reputation checks' });
      } else if (data?.provider_status === 'not_configured') {
        setState({ status: 'not_configured', data, message: 'AbuseIPDB API key is not configured' });
      } else if (data?.provider_status === 'disabled') {
        setState({ status: 'disabled', data, message: 'AbuseIPDB provider is disabled' });
      } else if (data?.enriched) {
        setState({ status: 'success', data, message: '' });
      } else if (data?.last_enriched_at && data?.provider_status && data.provider_status !== 'success') {
        setState({ status: 'failed', data, message: data?.error_message || 'AbuseIPDB lookup failed' });
      } else {
        setState({ status: 'not_found', data, message: '' });
      }
    } catch (err) {
      setHasLoaded(true);
      setState({ status: 'error', data: err?.response?.data || null, message: err?.response?.data?.message || 'Failed to load AbuseIPDB enrichment' });
    }
  }, [ip, active, target.privateIp]);

  useEffect(() => {
    if (!active) return;
    load().catch(() => {});
  }, [load, active]);

  async function refresh(force = false) {
    if (!canRefresh || target.privateIp) return;
    setRefreshing(true);
    try {
      const { data } = await api.post(`/enrichment/abuseipdb/ip/${encodeURIComponent(ip)}/refresh${force ? '?force=true' : ''}`, {
        ioc_id: iocId || undefined,
        value: iocValue || undefined,
        ioc_type: iocType || undefined
      });
      if (data?.enriched || data?.provider_status === 'success') {
        setState({ status: 'success', data, message: '' });
      } else {
        setState({ status: 'failed', data, message: data?.error_message || data?.error || data?.message || 'AbuseIPDB lookup failed' });
      }
    } catch (err) {
      const status = err?.response?.status;
      const body = err?.response?.data || {};
      const msg = status === 409
        ? (body.message || 'AbuseIPDB is not available')
        : (status === 429
          ? 'AbuseIPDB rate limit reached. Try again later.'
          : (body.message || body.error || 'AbuseIPDB lookup failed'));
      const nextStatus = body.provider_status === 'not_configured' ? 'not_configured'
        : (body.provider_status === 'disabled' ? 'disabled' : 'failed');
      setState({ status: nextStatus, data: body, message: msg });
    } finally {
      setRefreshing(false);
    }
  }

  const compactCardStyle = { marginBottom: compact ? 0 : 14, padding: '10px 12px', border: '1px solid #334155', borderRadius: 10, background: '#0b1220', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' };
  const d = state.data || {};
  const risk = abuseIpdbRiskMeta(d.risk_label);

  useEffect(() => {
    if (!onSnapshot) return;
    onSnapshot({
      status: state.status,
      score: d.abuseConfidenceScore,
      country: d.countryCode,
      isp: d.isp,
      usage_type: d.usageType
    });
  }, [state, d.abuseConfidenceScore, d.countryCode, d.isp, d.usageType, onSnapshot]);

  if (!active && !hasLoaded) return null;

  if (state.status === 'loading') {
    return <div style={compactCardStyle}><span style={{ color: '#94a3b8', fontSize: 13 }}>Loading AbuseIPDB enrichment...</span></div>;
  }

  if (state.status === 'private_ip') {
    return (
      <div style={{ ...compactCardStyle, borderColor: '#475569', flexDirection: 'column', alignItems: 'stretch' }}>
        <div style={{ fontWeight: 700, color: '#e2e8f0' }}>AbuseIPDB <span style={{ marginLeft: 8, border: '1px solid #475569', color: '#94a3b8', borderRadius: 999, padding: '2px 8px', fontSize: 11 }}>IP only</span></div>
        <AbuseIpdbTargetNote observable={target.observable} ip={ip} />
        <div style={{ color: '#94a3b8', fontSize: 13, marginTop: 6 }}>{state.message}</div>
      </div>
    );
  }

  if (state.status === 'not_configured') {
    return (
      <div style={{ ...compactCardStyle, borderColor: '#92400e', flexDirection: 'column', alignItems: 'stretch' }}>
        <div style={{ fontWeight: 700, color: '#e2e8f0' }}>AbuseIPDB</div>
        <div style={{ color: '#fcd34d', fontSize: 13, marginTop: 6 }}>{state.message}</div>
        {isAdmin ? <Link to="/administration/enrichment-providers" style={{ color: '#93c5fd', fontSize: 13, marginTop: 8 }}>Configure provider</Link> : null}
      </div>
    );
  }

  if (state.status === 'disabled') {
    return (
      <div style={{ ...compactCardStyle, flexDirection: 'column', alignItems: 'stretch' }}>
        <div style={{ fontWeight: 700, color: '#e2e8f0' }}>AbuseIPDB</div>
        <div style={{ color: '#94a3b8', fontSize: 13, marginTop: 6 }}>AbuseIPDB provider is disabled</div>
      </div>
    );
  }

  if (state.status === 'not_found') {
    return (
      <div style={{ ...compactCardStyle, flexDirection: 'column', alignItems: 'stretch' }}>
        <div>
          <div style={{ fontWeight: 700, color: '#e2e8f0' }}>AbuseIPDB <span style={{ marginLeft: 8, border: '1px solid #1d4ed8', color: '#93c5fd', borderRadius: 999, padding: '2px 8px', fontSize: 11 }}>IP reputation</span></div>
          <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 4 }}>Public IP abuse confidence and report summary</div>
        </div>
        <AbuseIpdbTargetNote observable={target.observable} ip={ip} />
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span style={{ color: '#cbd5e1', fontSize: 13 }}>No AbuseIPDB data yet for {ip}</span>
          {canRefresh ? <button type="button" onClick={() => refresh(false).catch(() => {})} disabled={refreshing}>{refreshing ? 'Refreshing…' : 'Refresh AbuseIPDB'}</button> : null}
        </div>
      </div>
    );
  }

  if (state.status === 'error' || state.status === 'failed') {
    return (
      <div style={{ ...compactCardStyle, borderColor: '#7f1d1d', flexDirection: 'column', alignItems: 'stretch' }}>
        <div style={{ fontWeight: 700, color: '#e2e8f0' }}>AbuseIPDB</div>
        <span style={{ color: '#fca5a5', fontSize: 13 }}>{state.message}</span>
        {canRefresh ? <button type="button" onClick={() => refresh(false).catch(() => {})} disabled={refreshing}>{refreshing ? 'Refreshing…' : 'Retry'}</button> : null}
      </div>
    );
  }

  return (
    <div style={{ marginBottom: compact ? 0 : 14, padding: compact ? 12 : 14, border: '1px solid #334155', borderRadius: compact ? 10 : 12, background: compact ? '#0b1220' : '#0f172a' }}>
      <EnrichmentIntelligenceStyles />
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10, flexWrap: 'wrap' }}>
        <div>
          <div style={{ fontWeight: 700, color: '#e2e8f0' }}>
            AbuseIPDB
            <span style={{ marginLeft: 8, border: '1px solid #1d4ed8', color: '#93c5fd', borderRadius: 999, padding: '2px 8px', fontSize: 11 }}>IP reputation</span>
            {d.cached ? <span style={{ marginLeft: 8, border: '1px solid #475569', color: '#94a3b8', borderRadius: 999, padding: '2px 8px', fontSize: 11 }}>Cached</span> : null}
          </div>
          <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 4 }}>
            {d.last_enriched_at || d.fetched_at ? `Last checked: ${formatUserDateTime(d.last_enriched_at || d.fetched_at)}` : 'On-demand IP reputation'}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {canRefresh ? <button type="button" onClick={() => refresh(false).catch(() => {})} disabled={refreshing}>{refreshing ? 'Refreshing…' : 'Refresh AbuseIPDB'}</button> : null}
          {canRefresh && isAdmin ? <button type="button" onClick={() => refresh(true).catch(() => {})} disabled={refreshing} title="Admin force refresh">Force</button> : null}
        </div>
      </div>

      <AbuseIpdbTargetNote observable={target.observable} ip={d.ipAddress || ip} />

      <div style={{ marginTop: 10, display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <span style={{ border: `1px solid ${risk.border}`, background: risk.bg, color: risk.color, borderRadius: 999, padding: '4px 10px', fontSize: 12, fontWeight: 700 }}>
          Score: {Number.isFinite(Number(d.abuseConfidenceScore)) ? d.abuseConfidenceScore : '—'} · {risk.text}
        </span>
      </div>

      <div className="enrichment-summary-grid" style={{ marginTop: 12 }}>
        <EnrichmentFieldCard label="IP" value={d.ipAddress || ip} variant="compact" />
        <EnrichmentFieldCard label="Total Reports" value={d.totalReports} />
        <EnrichmentFieldCard label="Distinct Reporters" value={d.numDistinctUsers} />
        <EnrichmentFieldCard label="Last Reported" value={d.lastReportedAt ? formatUserDateTime(d.lastReportedAt) : null} />
        <EnrichmentFieldCard label="Country" value={d.countryCode} />
        <EnrichmentFieldCard label="ISP" value={d.isp} wide />
        <EnrichmentFieldCard label="Usage Type" value={d.usageType} wide />
        <EnrichmentFieldCard label="Domain" value={d.domain} />
        <EnrichmentFieldCard label="Hostnames" value={Array.isArray(d.hostnames) && d.hostnames.length ? d.hostnames.join(', ') : null} wide />
      </div>

      {(!compact && Array.isArray(d.recent_reports_summary) && d.recent_reports_summary.length) ? (
        <div style={{ marginTop: 12, padding: 10, borderRadius: 8, border: '1px solid #334155', background: '#0b1220', fontSize: 12 }}>
          <div style={{ color: '#cbd5e1', fontWeight: 600, marginBottom: 6 }}>Recent reports (summary)</div>
          {d.recent_reports_summary.slice(0, 5).map((r, idx) => (
            <div key={idx} style={{ color: '#94a3b8', marginTop: idx ? 6 : 0 }}>
              {r.reportedAt ? formatUserDateTime(r.reportedAt) : '—'}
              {r.categories?.length ? ` · categories: ${r.categories.join(', ')}` : ''}
              {r.comment ? ` · ${r.comment}` : ''}
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function SpamhausDropEnrichmentCard({ iocId, iocValue, iocType, active = true, canRefresh = true, isAdmin = false, compact = false, onSnapshot }) {
  const [state, setState] = useState({ status: 'loading', data: null });
  const [refreshing, setRefreshing] = useState(false);
  const [hasEnriched, setHasEnriched] = useState(false);
  const [hasLoaded, setHasLoaded] = useState(false);

  const load = useCallback(async () => {
    if (!iocValue || !iocType || !active) return;
    setState((s) => ({ ...s, status: 'loading' }));
    try {
      const { data } = await api.get('/enrichment/spamhaus-drop/ioc', {
        params: { ioc_value: iocValue, ioc_type: iocType }
      });
      setHasLoaded(true);
      const status = String(data?.status || 'not_run');
      if (status === 'listed' || status === 'not_listed' || status === 'error' || status === 'failed') {
        setHasEnriched(true);
      }
      setState({ status: status === 'failed' ? 'error' : status, data });
    } catch {
      setHasLoaded(true);
      setState({ status: 'error', data: null });
    }
  }, [iocValue, iocType, active]);

  useEffect(() => {
    if (!active) return;
    load().catch(() => {});
  }, [load, active]);

  useEffect(() => {
    if (!onSnapshot) return;
    onSnapshot({ status: state.status, listed: state.data?.listed ?? null });
  }, [state, onSnapshot]);

  async function enrich() {
    if (!canRefresh) return;
    setRefreshing(true);
    try {
      const { data } = await api.post('/enrichment/spamhaus-drop/ioc/refresh', {
        ioc_value: iocValue,
        ioc_type: iocType,
        ioc_id: iocId || undefined
      });
      setHasEnriched(true);
      const status = String(data?.status || 'not_applicable');
      setState({ status: status === 'failed' ? 'error' : status, data });
    } catch {
      setHasEnriched(true);
      setState((s) => ({ ...s, status: 'error' }));
    } finally {
      setRefreshing(false);
    }
  }

  if (!active && !hasLoaded) return null;

  const d = state.data || {};
  const status = state.status;

  const cardBase = { marginBottom: compact ? 0 : 14, padding: compact ? 12 : 14, borderRadius: compact ? 10 : 12, background: compact ? '#0b1220' : '#0f172a' };

  const StatusBadge = ({ label, borderColor, color }) => (
    <span style={{ border: `1px solid ${borderColor}`, color, borderRadius: 999, padding: '2px 8px', fontSize: 11, marginLeft: 8, fontWeight: 600 }}>{label}</span>
  );

  const RefreshBtn = ({ label }) => canRefresh ? (
    <button type="button" onClick={() => enrich().catch(() => {})} disabled={refreshing} style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
      {refreshing ? 'Enriching…' : label}
    </button>
  ) : null;

  if (status === 'loading') {
    return (
      <div style={{ ...cardBase, border: '1px solid #334155' }}>
        <div style={{ fontWeight: 700, color: '#e2e8f0', fontSize: 14 }}>Spamhaus DROP</div>
        <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 6 }}>Loading Spamhaus DROP enrichment...</div>
      </div>
    );
  }

  if (status === 'not_run') {
    return (
      <div style={{ ...cardBase, border: '1px solid #334155' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <div style={{ fontWeight: 700, color: '#e2e8f0', fontSize: 14 }}>Spamhaus DROP</div>
          {canRefresh ? (
            <button type="button" onClick={() => enrich().catch(() => {})} disabled={refreshing} style={{ fontSize: 12 }}>
              {refreshing ? 'Enriching…' : 'Enrich with Spamhaus DROP'}
            </button>
          ) : null}
        </div>
        <div style={{ color: '#64748b', fontSize: 12, marginTop: 4 }}>CIDR blocklist — click to check</div>
      </div>
    );
  }

  if (status === 'not_applicable' || status === 'disabled') {
    return null;
  }

  if (status === 'dataset_not_synced') {
    return (
      <div style={{ ...cardBase, border: '1px solid #334155' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <div style={{ fontWeight: 700, color: '#e2e8f0', fontSize: 14 }}>
            Spamhaus DROP
            <StatusBadge label="Not synced" borderColor="#475569" color="#94a3b8" />
          </div>
          <RefreshBtn label="Refresh Spamhaus DROP" />
        </div>
        <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 6 }}>Dataset not yet synced</div>
        {isAdmin ? <Link to="/administration/enrichment-providers" style={{ color: '#93c5fd', fontSize: 12, marginTop: 6, display: 'inline-block' }}>Run sync in Administration</Link> : null}
      </div>
    );
  }

  if (status === 'error') {
    return (
      <div style={{ ...cardBase, border: '1px solid #7f1d1d' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <div style={{ fontWeight: 700, color: '#e2e8f0', fontSize: 14 }}>
            Spamhaus DROP
            <StatusBadge label="Error" borderColor="#7f1d1d" color="#fca5a5" />
          </div>
          <RefreshBtn label={hasEnriched ? 'Refresh Spamhaus DROP' : 'Enrich with Spamhaus DROP'} />
        </div>
        <div style={{ color: '#fca5a5', fontSize: 12, marginTop: 4 }}>Lookup failed</div>
      </div>
    );
  }

  if (status === 'listed') {
    return (
      <div style={{ ...cardBase, border: '1px solid #7f1d1d' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10, flexWrap: 'wrap' }}>
          <div>
            <div style={{ fontWeight: 700, color: '#e2e8f0', fontSize: 14 }}>
              Spamhaus DROP
              <StatusBadge label="Listed" borderColor="#7f1d1d" color="#fca5a5" />
            </div>
            <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 4 }}>IP found in Spamhaus DROP blocklist</div>
          </div>
          <RefreshBtn label="Refresh Spamhaus DROP" />
        </div>
        <div className="enrichment-summary-grid" style={{ marginTop: 10 }}>
          <EnrichmentFieldCard label="Target IP" value={d.target_ip} />
          <EnrichmentFieldCard label="Matched CIDR" value={d.matched_cidr} />
          <EnrichmentFieldCard label="List" value={d.list_type} />
          <EnrichmentFieldCard label="SBL ID" value={d.sblid} />
          <EnrichmentFieldCard label="RIR" value={d.rir} />
          <EnrichmentFieldCard label="Dataset status" value={d.dataset_status} />
        </div>
        {d.last_sync_at ? <div style={{ color: '#475569', fontSize: 11, marginTop: 10 }}>Last synced {formatUserDateTime(d.last_sync_at)}</div> : null}
      </div>
    );
  }

  if (status === 'not_listed') {
    return (
      <div style={{ ...cardBase, border: '1px solid #166534' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10, flexWrap: 'wrap' }}>
          <div>
            <div style={{ fontWeight: 700, color: '#e2e8f0', fontSize: 14 }}>
              Spamhaus DROP
              <StatusBadge label="Not listed" borderColor="#166534" color="#86efac" />
            </div>
            <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 4 }}>IP not found in Spamhaus DROP blocklist</div>
          </div>
          <RefreshBtn label="Refresh Spamhaus DROP" />
        </div>
        <div className="enrichment-summary-grid" style={{ marginTop: 10 }}>
          <EnrichmentFieldCard label="Target IP" value={d.target_ip} />
          {d.dataset_status && d.dataset_status !== 'healthy' ? <EnrichmentFieldCard label="Dataset status" value={d.dataset_status} /> : null}
        </div>
        {d.last_sync_at ? <div style={{ color: '#475569', fontSize: 11, marginTop: 8 }}>Last synced {formatUserDateTime(d.last_sync_at)}</div> : null}
      </div>
    );
  }

  return null;
}



const ENRICHMENT_INTELLIGENCE_LAYOUT_CSS = `
.enrichment-summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px;
  margin-top: 12px;
  align-items: stretch;
}
.enrichment-field-card {
  border: 1px solid #334155;
  border-radius: 8px;
  padding: 8px 10px;
  background: #0b1220;
  min-width: 0;
}
.enrichment-field-card.enrichment-field-wide {
  grid-column: span 2;
}
@media (max-width: 1200px) {
  .enrichment-field-card.enrichment-field-wide {
    grid-column: span 1;
  }
}
.enrichment-field-label {
  font-size: 11px;
  color: #94a3b8;
}
.enrichment-field-value {
  font-size: 13px;
  font-weight: 700;
  color: #e2e8f0;
  margin-top: 4px;
  min-width: 0;
}
.enrichment-field-value.is-wrap {
  overflow-wrap: anywhere;
  word-break: break-word;
}
.enrichment-field-value.is-compact {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.enrichment-detail-stack {
  margin-top: 12px;
  display: grid;
  gap: 10px;
}
.enrichment-detail-block {
  border: 1px solid #334155;
  border-radius: 8px;
  padding: 10px;
  background: #0b1220;
  min-width: 0;
}
.enrichment-detail-label {
  font-size: 11px;
  color: #94a3b8;
  margin-bottom: 6px;
}
.enrichment-detail-value {
  font-size: 13px;
  color: #e2e8f0;
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
}
.enrichment-target-note-value.is-compact {
  display: inline-block;
  max-width: 100%;
  vertical-align: bottom;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
`;

function EnrichmentIntelligenceStyles() {
  return <style>{ENRICHMENT_INTELLIGENCE_LAYOUT_CSS}</style>;
}

function EnrichmentFieldCard({ label, value, variant = 'wrap', wide = false, title }) {
  const display = value == null || value === '' ? '-' : String(value);
  const valueTitle = title ?? (variant === 'compact' && display !== '-' ? display : undefined);
  const cardClass = wide ? 'enrichment-field-card enrichment-field-wide' : 'enrichment-field-card';
  const valueClass = variant === 'compact' ? 'enrichment-field-value is-compact' : 'enrichment-field-value is-wrap';
  return (
    <div className={cardClass}>
      <div className="enrichment-field-label">{label}</div>
      <div className={valueClass} title={valueTitle}>{display}</div>
    </div>
  );
}

function EnrichmentDetailBlock({ label, value }) {
  const display = value == null || value === '' ? '-' : String(value);
  return (
    <div className="enrichment-detail-block">
      <div className="enrichment-detail-label">{label}</div>
      <div className="enrichment-detail-value">{display}</div>
    </div>
  );
}

function IpEnrichmentCard({ iocId, iocValue, iocType, active = true, isAdmin = false, compact = false, onSnapshot }) {
  const target = useMemo(() => isIpEnrichmentEligible(iocValue, iocType), [iocValue, iocType]);
  if (!target.eligible || !target.ip) return null;

  const [state, setState] = useState({ status: 'loading', data: null, message: '', providerConfigured: true });
  const [enriching, setEnriching] = useState(false);
  const [hasLoaded, setHasLoaded] = useState(false);
  const ip = target.ip;

  const load = useCallback(async () => {
    if (!ip || !active) return;
    setState((s) => ({ ...s, status: 'loading' }));
    try {
      const { data } = await api.get(`/enrichment/ip/${encodeURIComponent(ip)}`);
      setHasLoaded(true);
      if (data?.enriched) {
        setState({ status: 'success', data, message: '', providerConfigured: true });
      } else if (data?.last_enriched_at && data?.provider_status && data.provider_status !== 'success') {
        setState({
          status: 'failed',
          data,
          message: data?.error_message || 'IP enrichment failed',
          providerConfigured: true
        });
      } else {
        setState({ status: 'not_found', data, message: '', providerConfigured: true });
      }
    } catch (err) {
      setHasLoaded(true);
      const msg = err?.response?.data?.error || err?.response?.data?.message || 'Failed to load IP enrichment';
      setState({ status: 'error', data: err?.response?.data || null, message: msg, providerConfigured: true });
    }
  }, [ip, active]);

  useEffect(() => {
    if (!active) return;
    load().catch(() => {});
  }, [load, active]);

  async function enrich(force = false) {
    setEnriching(true);
    try {
      const { data } = await api.post(`/enrichment/ip/${encodeURIComponent(ip)}/refresh${force ? '?force=true' : ''}`, {
        ioc_id: iocId || undefined,
        value: iocValue || undefined,
        ioc_type: iocType || undefined
      });
      if (data?.enriched || data?.provider_status === 'success') {
        setState({ status: 'success', data, message: '', providerConfigured: true });
      } else {
        setState({
          status: 'failed',
          data,
          message: data?.error_message || data?.error || data?.message || 'IP enrichment failed',
          providerConfigured: true
        });
      }
    } catch (err) {
      const notConfigured = err?.response?.status === 409;
      const msg = notConfigured
        ? 'IPinfo Lite provider is not configured'
        : (err?.response?.status === 429
          ? 'IPinfo Lite rate limit reached. Try again later.'
          : (err?.response?.data?.error || err?.response?.data?.message || 'IP enrichment failed'));
      const responseData = err?.response?.data || null;
      if (responseData?.enriched && responseData?.refresh_error) {
        setState({
          status: 'success',
          data: responseData,
          message: `${msg}. Showing the last successful cached result.`,
          providerConfigured: true
        });
      } else {
        setState({
          status: notConfigured ? 'not_configured' : 'failed',
          data: responseData,
          message: msg,
          providerConfigured: !notConfigured
        });
      }
    } finally {
      setEnriching(false);
    }
  }

  const compactCardStyle = { marginBottom: compact ? 0 : 14, padding: '10px 12px', border: '1px solid #334155', borderRadius: 10, background: '#0b1220', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' };
  const d = state.data || {};
  const signals = d.derived_signals || {};

  useEffect(() => {
    if (!onSnapshot) return;
    onSnapshot({
      status: state.status,
      asn: d.asn,
      as_name: d.as_name,
      country: d.country || d.country_code,
      country_code: d.country_code,
      provider: 'IPinfo Lite'
    });
  }, [state.status, d.asn, d.as_name, d.country, d.country_code, onSnapshot]);

  const signalBadge = (label, on) => {
    const colors = on
      ? { b: '#166534', bg: 'rgba(22,163,74,.14)', t: '#86efac' }
      : { b: '#475569', bg: 'rgba(71,85,105,.18)', t: '#94a3b8' };
    return (
      <span key={label} style={{ padding: '4px 10px', borderRadius: 999, border: `1px solid ${colors.b}`, background: colors.bg, color: colors.t, fontSize: 11, fontWeight: 600 }}>
        {label}
      </span>
    );
  };

  if (!active && !hasLoaded) return null;

  if (state.status === 'loading') {
    return <div style={compactCardStyle}><span style={{ color: '#94a3b8', fontSize: 13 }}>Loading IP enrichment...</span></div>;
  }

  if (state.status === 'not_configured') {
    return (
      <div style={{ ...compactCardStyle, borderColor: '#92400e', flexDirection: 'column', alignItems: 'stretch' }}>
        <div style={{ fontWeight: 700, color: '#e2e8f0' }}>IP Enrichment</div>
        <div style={{ color: '#fcd34d', fontSize: 13, marginTop: 6 }}>IPinfo Lite provider is not configured</div>
        {isAdmin ? <Link to="/administration/enrichment-providers" style={{ color: '#93c5fd', fontSize: 13, marginTop: 8 }}>Configure provider</Link> : null}
      </div>
    );
  }

  if (state.status === 'not_found') {
    return (
      <div style={{ ...compactCardStyle, flexDirection: 'column', alignItems: 'stretch' }}>
        <div>
          <div style={{ fontWeight: 700, color: '#e2e8f0' }}>IP Enrichment <span style={{ marginLeft: 8, border: '1px solid #1d4ed8', color: '#93c5fd', borderRadius: 999, padding: '2px 8px', fontSize: 11 }}>IPinfo Lite</span></div>
          <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 4 }}>ASN, country, and continent from IPinfo Lite (on-demand)</div>
        </div>
        <div style={{ marginTop: 8, padding: 10, borderRadius: 8, border: '1px solid #334155', background: '#0b1220', fontSize: 12 }}>
          <div style={{ color: '#94a3b8' }}>Observed: <span style={{ color: '#e2e8f0' }}>{target.observable || '-'}</span></div>
          <div style={{ color: '#94a3b8', marginTop: 4 }}>Parsed IP: <span style={{ color: '#e2e8f0', fontWeight: 600 }}>{ip}</span></div>
        </div>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span style={{ color: '#cbd5e1', fontSize: 13 }}>No IP enrichment yet</span>
          <button type="button" onClick={() => enrich(false).catch(() => {})} disabled={enriching}>
            {enriching ? 'Enriching…' : 'Enrich IP'}
          </button>
        </div>
      </div>
    );
  }

  if (state.status === 'error' || state.status === 'failed') {
    return (
      <div style={{ ...compactCardStyle, borderColor: '#7f1d1d', flexDirection: 'column', alignItems: 'stretch' }}>
        <div style={{ fontWeight: 700, color: '#e2e8f0' }}>IP Enrichment</div>
        <span style={{ color: '#fca5a5', fontSize: 13 }}>{state.message || 'IP enrichment failed'}</span>
        <button type="button" onClick={() => enrich(false).catch(() => {})} disabled={enriching}>{enriching ? 'Enriching…' : 'Retry'}</button>
      </div>
    );
  }

  return (
    <div style={{ marginBottom: compact ? 0 : 14, padding: compact ? 12 : 14, border: '1px solid #334155', borderRadius: compact ? 10 : 12, background: compact ? '#0b1220' : '#0f172a' }}>
      <EnrichmentIntelligenceStyles />
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10, flexWrap: 'wrap' }}>
        <div>
          <div style={{ fontWeight: 700, color: '#e2e8f0' }}>
            IP Enrichment
            <span style={{ marginLeft: 8, border: '1px solid #1d4ed8', color: '#93c5fd', borderRadius: 999, padding: '2px 8px', fontSize: 11 }}>IPinfo Lite</span>
            {d.cached ? <span style={{ marginLeft: 8, border: '1px solid #475569', color: '#94a3b8', borderRadius: 999, padding: '2px 8px', fontSize: 11 }}>Cached</span> : null}
          </div>
          {!compact ? (
          <>
            <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 4 }}>
              {d.last_enriched_at ? `Last enriched: ${formatUserDateTime(d.last_enriched_at)}` : 'On-demand IP intelligence'}
            </div>
            {state.message ? <div style={{ color: '#fcd34d', fontSize: 11, marginTop: 4 }}>{state.message}</div> : null}
          </>
          ) : null}
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button type="button" onClick={() => enrich(false).catch(() => {})} disabled={enriching}>{enriching ? 'Enriching…' : 'Refresh'}</button>
          {isAdmin ? <button type="button" onClick={() => enrich(true).catch(() => {})} disabled={enriching} title="Admin force refresh">Force</button> : null}
        </div>
      </div>

      <div style={{ marginTop: 8, padding: 10, borderRadius: 8, border: '1px solid #334155', background: '#0b1220', fontSize: 12, minWidth: 0 }}>
        <div style={{ color: '#94a3b8' }}>Observed: <span style={{ color: '#e2e8f0', overflowWrap: 'anywhere' }}>{target.observable || '-'}</span></div>
        <div style={{ color: '#94a3b8', marginTop: 4 }}>Parsed IP: <span style={{ color: '#e2e8f0', fontWeight: 600 }}>{d.ip || ip}</span></div>
      </div>

      <div className="enrichment-summary-grid">
        <EnrichmentFieldCard label="IP" value={d.ip || ip} variant="compact" />
        <EnrichmentFieldCard label="ASN" value={d.asn} />
        <EnrichmentFieldCard label="AS Name" value={d.as_name} wide />
        <EnrichmentFieldCard label="AS Domain" value={d.as_domain} variant="compact" />
        <EnrichmentFieldCard label="Country" value={d.country} />
        <EnrichmentFieldCard label="Country Code" value={d.country_code} />
        <EnrichmentFieldCard label="Continent" value={d.continent} />
        <EnrichmentFieldCard label="Continent Code" value={d.continent_code} />
        <EnrichmentFieldCard label="Provider" value="IPinfo Lite" />
      </div>

      {!compact ? (
      <div style={{ marginTop: 12, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
        {signalBadge('IPinfo Available', signals.ipinfo_available)}
        {signalBadge('ASN Available', signals.asn_available)}
        {signalBadge('Country Available', signals.country_available)}
        {d.cached ? signalBadge('Cached', true) : null}
      </div>
      ) : null}
    </div>
  );
}

function RdapTargetNote({ data }) {
  const host = data?.normalized_host || data?.observable_value || '-';
  const rdapDomain = data?.rdap_domain || data?.root_domain || '-';
  const differs = host !== '-' && rdapDomain !== '-' && String(host).toLowerCase() !== String(rdapDomain).toLowerCase();
  return (
    <div style={{ marginTop: 8, padding: 10, borderRadius: 8, border: '1px solid #334155', background: '#0b1220', fontSize: 12, minWidth: 0 }}>
      <div style={{ color: '#94a3b8' }}>Observed / IOC Host: <span className="enrichment-target-note-value is-compact" style={{ color: '#e2e8f0', fontWeight: 600 }} title={host !== '-' ? host : undefined}>{host}</span></div>
      <div style={{ color: '#94a3b8', marginTop: 4 }}>RDAP Domain: <span className="enrichment-target-note-value is-compact" style={{ color: '#e2e8f0', fontWeight: 600 }} title={rdapDomain !== '-' ? rdapDomain : undefined}>{rdapDomain}</span></div>
      {differs ? (
        <div style={{ color: '#fcd34d', marginTop: 8, lineHeight: 1.45 }}>
          RDAP lookup was performed for the registrable domain: <b>{rdapDomain}</b>. Threat content may appear on the observed host ({host}); WHOIS/RDAP reflects the parent domain registrant, not the tenant subdomain alone.
        </div>
      ) : null}
    </div>
  );
}

function RdapEnrichmentCard({ iocId, iocValue, iocType, active = true, isAdmin = false, compact = false, onSnapshot }) {
  const eligibility = useMemo(() => isRdapEligibleObservable(iocValue, iocType), [iocValue, iocType]);
  if (!eligibility.eligible) return null;

  const type = String(iocType || '').toLowerCase();
  const value = String(iocValue || '').trim();
  const [state, setState] = useState({ status: 'loading', data: null, message: '' });
  const [enriching, setEnriching] = useState(false);
  const [hasLoaded, setHasLoaded] = useState(false);

  const load = useCallback(async () => {
    if (!value || !active) return;
    setState((s) => ({ ...s, status: 'loading' }));
    try {
      const { data } = await api.get('/enrichment/rdap', { params: { value, ioc_type: type } });
      setHasLoaded(true);
      if (data?.enriched || data?.rdap_status === 'success') {
        setState({ status: 'success', data, message: data?.message || '' });
      } else if (data?.last_attempt_at && data?.rdap_status && data.rdap_status !== 'success') {
        setState({
          status: 'failed',
          data,
          message: data?.error_message || data?.error || 'RDAP lookup failed'
        });
      } else {
        setState({ status: 'not_found', data, message: '' });
      }
    } catch (err) {
      setHasLoaded(true);
      const msg = err?.response?.data?.error || err?.response?.data?.message || 'Failed to load RDAP enrichment';
      setState({ status: 'error', data: err?.response?.data || null, message: msg });
    }
  }, [value, type, active]);

  useEffect(() => {
    if (!active) return;
    load().catch(() => {});
  }, [load, active]);

  async function enrich(force = false) {
    setEnriching(true);
    try {
      const res = await api.post('/enrichment/rdap/refresh', {
        value,
        force: force || undefined,
        ioc_type: type,
        ioc_id: iocId || undefined
      }, {
        validateStatus: (status) => status >= 200 && status < 600,
        timeout: 30000
      });
      const data = res.data;
      if (data?.enriched || data?.rdap_status === 'success') {
        setState({ status: 'success', data, message: data?.message || '' });
      } else {
        const rawMsg = data?.error_message || data?.error || data?.message || 'RDAP lookup failed';
        const msg = /aborted/i.test(String(rawMsg))
          ? 'RDAP lookup timed out. Try Retry again.'
          : rawMsg;
        setState({ status: 'failed', data, message: msg });
      }
    } catch (err) {
      const rawMsg = err?.response?.status === 429
        ? 'RDAP rate limit reached. Try again later.'
        : (err?.response?.data?.error || err?.response?.data?.message || err?.response?.data?.error_message || err?.message || 'RDAP lookup failed');
      const msg = /aborted|timeout/i.test(String(rawMsg))
        ? 'RDAP lookup timed out. Try Retry again.'
        : rawMsg;
      setState({ status: 'failed', data: err?.response?.data || null, message: msg });
    } finally {
      setEnriching(false);
    }
  }

  const compactCardStyle = { marginBottom: compact ? 0 : 14, padding: '10px 12px', border: '1px solid #334155', borderRadius: 10, background: '#0b1220', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' };
  const d = state.data || {};
  const signals = d.derived_signals || {};

  useEffect(() => {
    if (!onSnapshot) return;
    onSnapshot({
      status: state.status,
      root_domain: d.rdap_domain || d.root_domain,
      registrar: d.registrar,
      created: d.registration_date
    });
  }, [state.status, d.rdap_domain, d.root_domain, d.registrar, d.registration_date, onSnapshot]);

  const signalBadge = (label, on, tone = 'neutral') => {
    const colors = tone === 'warn'
      ? { b: '#92400e', bg: 'rgba(217,119,6,.14)', t: '#fcd34d' }
      : tone === 'ok'
        ? { b: '#166534', bg: 'rgba(22,163,74,.14)', t: '#86efac' }
        : { b: '#475569', bg: 'rgba(71,85,105,.18)', t: '#cbd5e1' };
    return (
      <span key={label} style={{ padding: '4px 10px', borderRadius: 999, border: `1px solid ${colors.b}`, background: colors.bg, color: colors.t, fontSize: 11, fontWeight: 600 }}>
        {label}{on === true ? '' : on === false ? ': No' : ''}
      </span>
    );
  };

  if (!active && !hasLoaded) return null;

  if (state.status === 'loading') {
    return <div style={compactCardStyle}><span style={{ color: '#94a3b8', fontSize: 13 }}>Loading RDAP enrichment...</span></div>;
  }

  if (state.status === 'not_found') {
    return (
      <div style={{ ...compactCardStyle, flexDirection: 'column', alignItems: 'stretch' }}>
        <div>
          <div style={{ fontWeight: 700, color: '#e2e8f0' }}>RDAP / WHOIS Enrichment</div>
          <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 4 }}>Registration data from RDAP (on-demand only)</div>
        </div>
        {state.data ? <RdapTargetNote data={state.data} /> : <RdapTargetNote data={{ normalized_host: value, rdap_domain: value }} />}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span style={{ color: '#cbd5e1', fontSize: 13 }}>No RDAP enrichment yet</span>
          <button type="button" onClick={() => enrich(false).catch(() => {})} disabled={enriching}>
            {enriching ? 'Enriching…' : 'Enrich RDAP'}
          </button>
        </div>
      </div>
    );
  }

  if (state.status === 'error' || state.status === 'failed') {
    return (
      <div style={{ ...compactCardStyle, borderColor: '#7f1d1d', flexDirection: 'column', alignItems: 'stretch' }}>
        <div style={{ fontWeight: 700, color: '#e2e8f0' }}>RDAP / WHOIS Enrichment</div>
        {state.data ? <RdapTargetNote data={state.data} /> : null}
        <span style={{ color: '#fca5a5', fontSize: 13 }}>{state.message || 'RDAP lookup failed'}</span>
        <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
          <button type="button" onClick={() => enrich(false).catch(() => {})} disabled={enriching}>{enriching ? 'Enriching…' : 'Retry'}</button>
        </div>
      </div>
    );
  }

  const nsList = Array.isArray(d.nameservers) ? d.nameservers : [];
  const statusList = Array.isArray(d.statuses) ? d.statuses : [];

  const rdapDomainValue = d.rdap_domain || d.root_domain || '-';
  const dataSourceLabel = d.data_source === 'db'
    ? 'Database'
    : d.data_source === 'provider'
      ? 'Provider'
      : d.data_source === 'forced_provider'
        ? 'Forced Provider'
        : d.data_source === 'error'
          ? 'DB + refresh error'
          : null;
  const infoLine = d.message
    || (d.data_source === 'db' && d.last_success_at ? `Stored RDAP data found. Last fetched: ${formatUserDateTime(d.last_success_at)}` : '')
    || (d.data_source === 'provider' ? 'Fresh RDAP data fetched and stored.' : '')
    || (d.data_source === 'forced_provider' ? 'Fresh RDAP data fetched and stored.' : '');

  return (
    <div style={{ marginBottom: compact ? 0 : 14, padding: compact ? 12 : 14, border: '1px solid #334155', borderRadius: compact ? 10 : 12, background: compact ? '#0b1220' : '#0f172a' }}>
      <EnrichmentIntelligenceStyles />
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10, flexWrap: 'wrap' }}>
        <div>
          <div style={{ fontWeight: 700, color: '#e2e8f0' }}>
            RDAP / WHOIS Enrichment
            {dataSourceLabel ? <span style={{ marginLeft: 8, border: '1px solid #475569', color: '#cbd5e1', borderRadius: 999, padding: '2px 8px', fontSize: 11 }}>{dataSourceLabel}</span> : null}
            {d.cached ? <span style={{ marginLeft: 8, border: '1px solid #475569', color: '#94a3b8', borderRadius: 999, padding: '2px 8px', fontSize: 11 }}>Cached</span> : null}
          </div>
          {!compact ? (
          <>
          <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 4 }}>
            {d.last_success_at ? `Last successful provider fetch: ${formatUserDateTime(d.last_success_at)}` : (d.last_enriched_at ? `Domain cache last enriched: ${formatUserDateTime(d.last_enriched_at)}` : 'Registration data from RDAP')}
          </div>
          {d.last_enriched_at ? (
            <div style={{ color: '#64748b', fontSize: 11, marginTop: 4, lineHeight: 1.45, maxWidth: 420 }}>
              RDAP data is cached by root domain and may predate this specific IOC record.
            </div>
          ) : null}
          </>
          ) : null}
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button type="button" onClick={() => enrich(false).catch(() => {})} disabled={enriching}>{enriching ? 'Enriching…' : 'Refresh'}</button>
          {isAdmin ? <button type="button" onClick={() => enrich(true).catch(() => {})} disabled={enriching} title="Admin force refresh (5 min cooldown)">Force</button> : null}
        </div>
      </div>

      <RdapTargetNote data={d} />

      {infoLine ? (
        <div style={{ marginTop: 8, color: d.data_source === 'error' ? '#fcd34d' : '#93c5fd', fontSize: 12, lineHeight: 1.45 }}>
          {infoLine}
        </div>
      ) : null}
      {d.last_error ? (
        <div style={{ marginTop: 6, color: '#fca5a5', fontSize: 12, lineHeight: 1.45 }}>
          Latest refresh failed{d.last_attempt_at ? ` at ${formatUserDateTime(d.last_attempt_at)}` : ''}: {d.last_error}
        </div>
      ) : null}

      <div className="enrichment-summary-grid">
        <EnrichmentFieldCard label="RDAP Domain" value={rdapDomainValue} variant="compact" wide />
        <EnrichmentFieldCard label="Registrar" value={d.registrar} variant="wrap" />
        <EnrichmentFieldCard
          label="Domain Age"
          value={Number.isFinite(Number(d.domain_age_days)) ? `${d.domain_age_days} days` : '-'}
        />
        <EnrichmentFieldCard label="Registration Date" value={formatUserDateTime(d.registration_date)} />
        <EnrichmentFieldCard label="Last Changed" value={formatUserDateTime(d.last_changed_date)} />
        <EnrichmentFieldCard label="Expiration Date" value={formatUserDateTime(d.expiration_date)} />
        <EnrichmentFieldCard label="RDAP Status" value={d.rdap_status} />
        <EnrichmentFieldCard label="Data Source" value={dataSourceLabel || d.data_source} />
      </div>

      {!compact ? (
      <div className="enrichment-detail-stack">
        <EnrichmentDetailBlock label="Nameservers" value={nsList.length ? nsList.join(', ') : '-'} />
        <EnrichmentDetailBlock label="Status Codes" value={statusList.length ? statusList.join(' · ') : '-'} />
      </div>
      ) : null}

      {!compact ? (
      <div style={{ marginTop: 12, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
        {signalBadge('RDAP Available', signals.rdap_available, signals.rdap_available ? 'ok' : 'neutral')}
        {signals.newly_registered_domain ? signalBadge('Newly Registered', true, 'warn') : null}
        {signals.expiring_soon ? signalBadge('Expiring Soon', true, 'warn') : null}
        {signals.redacted_or_private ? signalBadge('Privacy / Redacted', true, 'neutral') : null}
        {signals.registrar_available ? signalBadge('Registrar Available', true, 'ok') : null}
        {signals.nameservers_available ? signalBadge('Nameservers Available', true, 'ok') : null}
      </div>
      ) : null}
    </div>
  );
}

const TAG_PICKER_LIMIT = 5;
const TAG_PICKER_ITEM_HEIGHT = 34;
const TAG_PICKER_LIST_HEIGHT = TAG_PICKER_ITEM_HEIGHT * TAG_PICKER_LIMIT + 6 * (TAG_PICKER_LIMIT - 1);

const IOC_DETAIL_TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'intelligence', label: 'Intelligence' },
  { id: 'audit', label: 'Audit / History', adminOnly: true }
];

function IocDetailTabBar({ tabs, activeTab, onChange }) {
  return (
    <div
      role="tablist"
      aria-label="IOC detail sections"
      style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginBottom: 14, borderBottom: '1px solid #334155' }}
    >
      {tabs.map((t) => {
        const active = activeTab === t.id;
        return (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(t.id)}
            style={{
              padding: '8px 12px',
              border: 'none',
              borderBottom: active ? '2px solid #93c5fd' : '2px solid transparent',
              marginBottom: -1,
              borderRadius: 0,
              background: 'transparent',
              color: active ? '#e2e8f0' : '#94a3b8',
              fontWeight: active ? 700 : 500,
              fontSize: 13,
              cursor: 'pointer'
            }}
          >
            {t.label}
          </button>
        );
      })}
    </div>
  );
}

function iocAuditMetadataSummary(metadata) {
  if (!metadata || typeof metadata !== 'object') return '-';
  const confidenceText = formatConfidenceAuditMetadata(metadata);
  if (confidenceText) return confidenceText;
  const catalogLinkText = formatCatalogLinkAuditSummary(metadata);
  if (catalogLinkText) return catalogLinkText;
  const taxonomyText = formatTaxonomyAuditMetadata(metadata);
  if (taxonomyText) return taxonomyText;
  const expirationParts = [];
  const iocValue = auditMetadataValue(metadata, 'ioc_value');
  const iocType = auditMetadataValue(metadata, 'ioc_observable_type', 'observable_type');
  if (iocValue) expirationParts.push(String(iocValue));
  if (iocType) expirationParts.push(String(iocType));
  const statusTransition = formatAuditStatusTransition(metadata);
  if (statusTransition && statusTransition !== '—') expirationParts.push(statusTransition);
  const reason = auditMetadataValue(metadata, 'reason');
  if (reason) expirationParts.push(formatExpirationAuditReasonLabel(reason));
  const expirationPolicy = auditMetadataValue(metadata, 'expiration_policy');
  if (expirationPolicy) expirationParts.push(formatExpirationPolicyLabel(expirationPolicy));
  const expireDays = auditMetadataValue(metadata, 'expire_days');
  if (expireDays != null && expireDays !== '') expirationParts.push(`${expireDays} days`);
  const feedName = auditMetadataValue(metadata, 'feed_name');
  if (feedName) expirationParts.push(String(feedName));
  if (expirationParts.length) return expirationParts.join(' · ');
  if (metadata.reference_type || metadata.assessment_impact || metadata.title) {
    const refParts = [];
    if (metadata.title) refParts.push(String(metadata.title));
    if (metadata.reference_type) refParts.push(String(metadata.reference_type));
    if (metadata.assessment_impact) refParts.push(String(metadata.assessment_impact));
    if (metadata.tlp) refParts.push(`TLP:${String(metadata.tlp).toUpperCase()}`);
    if (metadata.url) refParts.push(String(metadata.url));
    if (refParts.length) return refParts.join(' · ');
  }
  const parts = [];
  if (metadata.provider) parts.push(String(metadata.provider));
  if (metadata.tag_name) parts.push(`tag: ${metadata.tag_name}`);
  if (metadata.tag && !metadata.tag_name) parts.push(`tag: ${metadata.tag}`);
  if (metadata.source_name || metadata.source) {
    const src = metadata.source_name || metadata.source;
    if (metadata.tag || metadata.tag_name) parts.push(`source: ${src}`);
  }
  if (metadata.cached === true) parts.push('cached');
  const target = metadata.target_value || metadata.root_domain || metadata.lookup_value || metadata.ip || metadata.target_ip;
  if (target) parts.push(`target: ${target}`);
  else if (metadata.root_domain) parts.push(`root: ${metadata.root_domain}`);
  if (metadata.ip && !String(target || '').includes(String(metadata.ip))) parts.push(`ip: ${metadata.ip}`);
  if (metadata.error_message) parts.push(String(metadata.error_message));
  if (metadata.malicious != null || metadata.suspicious != null) {
    parts.push(`detections: ${metadata.malicious ?? 0}/${metadata.suspicious ?? 0}`);
  }
  return parts.length ? parts.join(' · ') : '-';
}

function IocAuditHistoryPanel({ iocId, enabled }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!enabled || !iocId) return undefined;
    let cancelled = false;
    (async () => {
      setLoading(true);
      setError('');
      try {
        const { data } = await api.get(`/ioc/${iocId}/audit-logs`, { params: { limit: 50 } });
        if (cancelled) return;
        setItems(Array.isArray(data?.items) ? data.items : []);
      } catch (err) {
        if (!cancelled) {
          setItems([]);
          setError(apiErrorMessage(err, 'Failed to load audit history'));
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })().catch(() => {});
    return () => { cancelled = true; };
  }, [enabled, iocId]);

  if (!enabled) return null;

  if (loading) return <div style={{ color: '#94a3b8', fontSize: 13 }}>Loading audit history...</div>;
  if (error) return <div style={{ color: '#fca5a5', fontSize: 13 }}>{error}</div>;
  if (!items.length) {
    return <div style={{ padding: 12, border: '1px solid #334155', borderRadius: 10, color: '#94a3b8', fontSize: 13 }}>No audit history for this IOC yet.</div>;
  }

  return (
    <div style={{ border: '1px solid #334155', borderRadius: 10, overflow: 'hidden' }}>
      <div style={{ padding: 10, borderBottom: '1px solid #334155', background: '#1f2937', fontWeight: 700 }}>Audit / History</div>
      <div style={{ overflowX: 'auto' }}>
        <table width="100%" cellPadding="10" style={{ borderCollapse: 'collapse', fontSize: 13, minWidth: 980 }}>
          <thead>
            <tr style={{ textAlign: 'left', background: '#111827' }}>
              <th>Date</th><th>Actor</th><th>Action</th><th>Entity</th><th>Status</th><th>Source</th><th>IP</th><th>Details</th>
            </tr>
          </thead>
          <tbody>
            {items.map((row) => (
              <tr key={row.id} style={{ borderTop: '1px solid #334155' }}>
                <td style={{ whiteSpace: 'nowrap' }}>{formatUserDateTime(row.created_at)}</td>
                <td>{row.actor_username || row.actor_email || '-'}</td>
                <td>{row.action_label || row.action}</td>
                <td style={{ overflowWrap: 'anywhere' }}>{formatAuditEntityLabel(row)}</td>
                <td>{row.status || '-'}</td>
                <td>{row.source || '-'}</td>
                <td style={{ whiteSpace: 'nowrap' }}>{row.ip_address || '-'}</td>
                <td style={{ color: '#94a3b8', overflowWrap: 'anywhere' }}>{iocAuditMetadataSummary(row.metadata)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function IOCDetailsPage() {
  const { publicId } = useParams();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { isAdmin, canWrite } = useSession();
  const sourceColorIndex = useSourceColorIndex();
  const requestRequiredReason = useReasonPrompt();
  const requestConfirm = useAppConfirm();
  const detailsPublicId = String(publicId || '').trim();
  const ui = PUBLISHED_FEEDS_UI;
  const watchlistFeedback = useAppFeedback();
  const aliasNotice = String(searchParams.get('alias_notice') || '').trim();
  const [watchlisted, setWatchlisted] = useState(false);
  const [watchlistPending, setWatchlistPending] = useState(false);

  // Per-user watchlist membership for this IOC — fetched separately from the
  // shared/cached details payload so one user's star state never leaks to another.
  useEffect(() => {
    if (!detailsPublicId) return undefined;
    let cancelled = false;
    (async () => {
      try {
        const { data: wl } = await api.get(`/ioc/${encodeURIComponent(detailsPublicId)}/watchlist`);
        if (!cancelled) setWatchlisted(Boolean(wl?.watchlisted));
      } catch {
        /* non-fatal: default to not-watchlisted */
      }
    })();
    return () => { cancelled = true; };
  }, [detailsPublicId]);

  const toggleWatchlistDetail = async () => {
    if (!detailsPublicId || watchlistPending) return;
    const current = watchlisted;
    const { method, optimistic } = planWatchlistToggle(current);
    setWatchlisted(optimistic);
    setWatchlistPending(true);
    try {
      if (method === 'PUT') await api.put(`/ioc/${encodeURIComponent(detailsPublicId)}/watchlist`);
      else await api.delete(`/ioc/${encodeURIComponent(detailsPublicId)}/watchlist`);
    } catch (err) {
      setWatchlisted(current); // rollback
      watchlistFeedback.error(apiErrorMessage(err, watchlistToggleErrorMessage(optimistic)));
    } finally {
      setWatchlistPending(false);
    }
  };

  const [loading, setLoading] = useState(true);
  const [data, setData] = useState({ summary: null, sources: [], matches: [], suppression: { active: false } });
  const [iocTags, setIocTags] = useState([]);
  const [iocContextTags, setIocContextTags] = useState([]);
  const [hiddenSourceTags, setHiddenSourceTags] = useState([]);
  const [showHiddenSourceTags, setShowHiddenSourceTags] = useState(false);
  const [tagSuggestions, setTagSuggestions] = useState([]);
  const [tagSearch, setTagSearch] = useState('');
  const [tagsLoading, setTagsLoading] = useState(false);
  const [tagsSaving, setTagsSaving] = useState(false);
  const [tagDropdownOpen, setTagDropdownOpen] = useState(false);
  const tagDropdownRef = useRef(null);
  const [showSuppressModal, setShowSuppressModal] = useState(false);
  const [suppressReason, setSuppressReason] = useState('');
  const [suppressHashScope, setSuppressHashScope] = useState('file');
  const [suppressPreset, setSuppressPreset] = useState('never');
  const [suppressCustomDate, setSuppressCustomDate] = useState('');
  const [suppressSaving, setSuppressSaving] = useState(false);
  const [suppressError, setSuppressError] = useState('');
  const [showRemoveConfirm, setShowRemoveConfirm] = useState(false);
  const [removeSaving, setRemoveSaving] = useState(false);
  const [removeError, setRemoveError] = useState('');
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [deleteConfirmText, setDeleteConfirmText] = useState('');
  const [deleteLoading, setDeleteLoading] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  // Source-level removal (detach one manual/custom source from this IOC).
  const [pendingSourceRemoval, setPendingSourceRemoval] = useState(null);
  const [sourceRemovalLoading, setSourceRemovalLoading] = useState(false);
  const [sourceRemovalError, setSourceRemovalError] = useState('');
  const [actionToast, setActionToast] = useState('');
  const [activeTab, setActiveTab] = useState('overview');
  const [pendingAction, setPendingAction] = useState(null);
  const [actionReason, setActionReason] = useState('');
  const [actionExpireAt, setActionExpireAt] = useState('');
  const [actionExpirationPolicy, setActionExpirationPolicy] = useState('expire_after_days');
  const [actionExpireDays, setActionExpireDays] = useState('30');
  const [actionLoading, setActionLoading] = useState(false);
  const [actionError, setActionError] = useState('');
  const [actionRefreshWarn, setActionRefreshWarn] = useState(''); // page-level warning after modal closes
  const [showConfidenceModal, setShowConfidenceModal] = useState(false);
  const [confidenceDraft, setConfidenceDraft] = useState('medium');
  const [confidenceReason, setConfidenceReason] = useState('');
  const [confidenceSaving, setConfidenceSaving] = useState(false);
  const [confidenceError, setConfidenceError] = useState('');
  const { options: threatClassOptions, labelFor: threatClassLabelFor } = useThreatClassifications();
  const [threatActors, setThreatActors] = useState([]);
  const [showThreatClassModal, setShowThreatClassModal] = useState(false);
  const [threatClassDraft, setThreatClassDraft] = useState([]);
  const [threatClassSaving, setThreatClassSaving] = useState(false);
  const [threatClassError, setThreatClassError] = useState('');
  const threatClassSearchRef = useRef(null);
  const [showThreatActorModal, setShowThreatActorModal] = useState(false);
  const [threatActorDraft, setThreatActorDraft] = useState([]);
  const [threatActorSaving, setThreatActorSaving] = useState(false);
  const [threatActorError, setThreatActorError] = useState('');
  const threatActorSearchRef = useRef(null);
  const [showMalwareFamilyModal, setShowMalwareFamilyModal] = useState(false);
  const [malwareFamilyDraft, setMalwareFamilyDraft] = useState([]);
  const [malwareFamilySaving, setMalwareFamilySaving] = useState(false);
  const [malwareFamilyError, setMalwareFamilyError] = useState('');
  const malwareFamilySearchRef = useRef(null);
  // Source-reported Threat Actor / Malware Family → local catalog ("+" on a chip).
  const [catalogLinkTarget, setCatalogLinkTarget] = useState(null);
  const loadGuardRef = useRef(null);
  if (loadGuardRef.current === null) loadGuardRef.current = createLatestOnly();

  async function load() {
    const isStale = loadGuardRef.current.next();
    setLoading(true);
    if (!detailsPublicId) {
      if (!isStale()) {
        setData({ summary: null, sources: [], matches: [] });
        setLoading(false);
      }
      return { ok: false };
    }
    try {
      const res = await api.get('/ioc/details', { params: { public_id: detailsPublicId } });
      if (isStale()) return { ok: false, stale: true };
      const payload = res.data || { summary: null, sources: [], matches: [], suppression: { active: false } };
      const redirect = resolveCanonicalDetailRedirect({
        requestedPublicId: detailsPublicId,
        summary: payload.summary,
        fileArtifact: payload.file_artifact
      });
      if (redirect?.toPublicId) {
        const next = new URLSearchParams();
        next.set('alias_notice', redirect.message);
        navigate(`/ioc/details/${redirect.toPublicId}?${next.toString()}`, { replace: true });
        return { ok: true, redirected: true };
      }
      setData(payload);
      return { ok: true };
    } catch {
      if (isStale()) return { ok: false, stale: true };
      setData({ summary: null, sources: [], matches: [] });
      return { ok: false };
    } finally {
      if (!isStale()) setLoading(false);
    }
  }

  async function loadIocTags(iocId) {
    if (!iocId) {
      setIocTags([]);
      return;
    }

    try {
      const res = await api.get(`/ioc/${iocId}/tags`);
      setIocTags(Array.isArray(res.data) ? res.data : []);
    } catch (err) {
      console.log('[ioc-tags] load failed', err);
      setIocTags([]);
    }
  }

  // Tags inherited from linked Threat Library reports (managed on the report, read-only here).
  async function loadIocContextTags(iocId) {
    if (!iocId) {
      setIocContextTags([]);
      return;
    }
    try {
      const res = await api.get(`/ioc/${iocId}/tags/threat-library`);
      setIocContextTags(Array.isArray(res.data?.items) ? res.data.items : []);
    } catch (err) {
      console.log('[ioc-tags] threat library context load failed', err);
      setIocContextTags([]);
    }
  }

  async function loadHiddenSourceTags(iocId) {
    if (!iocId) {
      setHiddenSourceTags([]);
      return;
    }
    try {
      const res = await api.get(`/ioc/${iocId}/tags/source/hidden`);
      setHiddenSourceTags(Array.isArray(res.data?.items) ? res.data.items : []);
    } catch (err) {
      console.log('[ioc-tags] hidden source load failed', err);
      setHiddenSourceTags([]);
    }
  }

  function patchFeedIntelligenceTags(nextTags) {
    setData((prev) => {
      if (!prev?.summary) return prev;
      const fi = prev.summary.feed_intelligence || {};
      return {
        ...prev,
        summary: {
          ...prev.summary,
          feed_intelligence: {
            ...fi,
            tags: Array.isArray(nextTags) ? nextTags : []
          }
        }
      };
    });
  }

  async function loadTagSuggestions(search = '') {
    setTagsLoading(true);
    try {
      const excludeIds = iocTags.map((t) => Number(t.id)).filter((id) => Number.isFinite(id) && id > 0);
      const res = await api.get('/tags', {
        params: {
          active: true,
          limit: TAG_PICKER_LIMIT,
          q: String(search || '').trim() || undefined,
          exclude_ids: excludeIds.length ? excludeIds.join(',') : undefined
        }
      });
      setTagSuggestions(Array.isArray(res.data) ? res.data : []);
    } catch (err) {
      console.log('[ioc-tags] list failed', err);
      setTagSuggestions([]);
    } finally {
      setTagsLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    (async () => {
      await load().catch(() => {});
      if (!active) return;
    })();
    return () => { active = false; };
  }, [detailsPublicId]);

  useEffect(() => {
    setActiveTab('overview');
  }, [detailsPublicId]);

  useEffect(() => {
    if (!isAdmin && activeTab === 'audit') setActiveTab('overview');
  }, [isAdmin, activeTab]);

  useEffect(() => {
    if (!canWrite) return undefined;
    let active = true;
    (async () => {
      try {
        // Malware families are searched server-side by the editor; not preloaded.
        const { data: actorData } = await api.get('/threat-actors');
        if (!active) return;
        setThreatActors(Array.isArray(actorData?.threat_actors) ? actorData.threat_actors : []);
      } catch {
        if (!active) return;
        setThreatActors([]);
      }
    })();
    return () => { active = false; };
  }, [canWrite]);

  useEffect(() => {
    const iocId = Number(data?.summary?.id);
    if (!Number.isFinite(iocId) || iocId <= 0) {
      setIocTags([]);
      setIocContextTags([]);
      setHiddenSourceTags([]);
      setShowHiddenSourceTags(false);
      return;
    }
    loadIocTags(iocId).catch(() => {});
    loadIocContextTags(iocId).catch(() => {});
    loadHiddenSourceTags(iocId).catch(() => {});
  }, [data?.summary?.id]);

  useEffect(() => {
    if (!tagDropdownOpen) {
      setTagSearch('');
      setTagSuggestions([]);
      return undefined;
    }
    const delayMs = String(tagSearch || '').trim() ? 250 : 0;
    const timer = setTimeout(() => {
      loadTagSuggestions(tagSearch).catch(() => {});
    }, delayMs);
    return () => clearTimeout(timer);
  }, [tagDropdownOpen, tagSearch, iocTags]);

  useEffect(() => {
    if (!actionToast) return undefined;
    const t = setTimeout(() => setActionToast(''), 3500);
    return () => clearTimeout(t);
  }, [actionToast]);

  useEffect(() => {
    if (!actionRefreshWarn) return undefined;
    const t = setTimeout(() => setActionRefreshWarn(''), 8000);
    return () => clearTimeout(t);
  }, [actionRefreshWarn]);

  async function submitSuppress() {
    const iocId = Number(data?.summary?.id);
    if (!Number.isFinite(iocId) || iocId <= 0) return;
    const reason = String(suppressReason || '').trim();
    if (!reason) {
      setSuppressError('Reason is required');
      return;
    }
    setSuppressSaving(true);
    setSuppressError('');
    try {
      const obsType = String(summary?.observable_type || '').toLowerCase();
      const canFileScope = ['md5', 'sha1', 'sha256'].includes(obsType)
        && Array.isArray(data?.file_artifact?.known_hashes)
        && data.file_artifact.known_hashes.length > 0;
      const body = {
        scope: 'global',
        reason,
        expires_at: expiresAtFromPreset(suppressPreset, suppressCustomDate)
      };
      if (canFileScope) body.hash_scope = suppressHashScope === 'exact' ? 'exact' : 'file';
      await api.post(`/ioc/${iocId}/suppress`, body);
      setShowSuppressModal(false);
      setSuppressReason('');
      setSuppressHashScope('file');
      setSuppressPreset('never');
      setSuppressCustomDate('');
      setActionToast('IOC marked as false positive');
      await load();
    } catch (err) {
      const msg = apiErrorMessage(err, 'Suppression failed');
      setSuppressError(msg.includes('Forbidden') ? 'You do not have permission to modify suppressions' : msg);
    } finally {
      setSuppressSaving(false);
    }
  }

  async function submitDisableSuppression() {
    const iocId = Number(data?.summary?.id);
    if (!Number.isFinite(iocId) || iocId <= 0) return;
    const reason = await requestRequiredReason('Disable IOC suppression');
    if (!reason) return;
    setRemoveSaving(true);
    setRemoveError('');
    try {
      await api.delete(`/ioc/${iocId}/suppress`, { data: { reason } });
      setShowRemoveConfirm(false);
      setActionToast('Suppression disabled');
      await load();
    } catch (err) {
      const msg = apiErrorMessage(err, 'Suppression failed');
      setRemoveError(msg.includes('Forbidden') ? 'You do not have permission to modify suppressions' : msg);
    } finally {
      setRemoveSaving(false);
    }
  }

  async function submitDeleteIoc() {
    const pubId = summary?.public_id;
    if (!pubId) return;
    if (deleteConfirmText.trim().toLowerCase() !== 'delete') return;
    setDeleteLoading(true);
    setDeleteError('');
    try {
      await api.delete(`/ioc/${pubId}`, { data: { confirmation: deleteConfirmText.trim().toLowerCase() } });
      setShowDeleteModal(false);
      navigate('/ioc');
    } catch (err) {
      setDeleteError(apiErrorMessage(err, 'Failed to delete IOC'));
    } finally {
      setDeleteLoading(false);
    }
  }

  function openSourceRemoval(src) {
    if (!src || src.source_type !== 'manual' || !src.removable) return;
    const activeCount = (Array.isArray(data?.active_sources) ? data.active_sources : [])
      .filter((s) => String(s.status || 'active').toLowerCase() === 'active').length;
    setSourceRemovalError('');
    setPendingSourceRemoval({
      sourceId: src.ioc_source_id,
      sourceName: src.name || 'this source',
      publicId: src.publisher_public_id || summary?.public_id || null,
      isLastActiveSource: activeCount <= 1
    });
  }

  function cancelSourceRemoval() {
    if (sourceRemovalLoading) return;
    setPendingSourceRemoval(null);
    setSourceRemovalError('');
  }

  async function submitSourceRemoval() {
    if (!pendingSourceRemoval || sourceRemovalLoading) return;
    const pubId = pendingSourceRemoval.publicId || summary?.public_id;
    const sourceId = pendingSourceRemoval.sourceId;
    if (!pubId || !Number.isFinite(Number(sourceId))) return;

    setSourceRemovalLoading(true);
    setSourceRemovalError('');
    try {
      const { data: resp } = await api.delete(`/ioc/${pubId}/sources/manual/${Number(sourceId)}`);
      setPendingSourceRemoval(null);
      setActionToast(`Removed from ${pendingSourceRemoval.sourceName}`);

      const canonical = resp?.canonical_public_id || null;
      if (!canonical) {
        // Nothing survived for this observable — the IOC no longer exists. Return
        // to the list (consistent with global delete navigation).
        navigate('/ioc');
        return;
      }
      if (canonical !== pubId) {
        // The viewed row was the removed membership; jump to a surviving sibling
        // so IOC details keep rendering without a manual browser reload.
        navigate(`/ioc/details/${canonical}`, { replace: true });
        return;
      }
      // Re-query canonical details in place so every panel (status, expires,
      // source counts, active/historical sources) updates immediately.
      await load();
    } catch (err) {
      setSourceRemovalError(apiErrorMessage(err, 'Failed to remove IOC from source'));
    } finally {
      setSourceRemovalLoading(false);
    }
  }

  useEffect(() => {
    if (!tagDropdownOpen) return undefined;
    const onDocMouseDown = (evt) => {
      if (!tagDropdownRef.current) return;
      if (!tagDropdownRef.current.contains(evt.target)) {
        setTagDropdownOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocMouseDown);
    return () => document.removeEventListener('mousedown', onDocMouseDown);
  }, [tagDropdownOpen]);

  async function addIocTag(tagId) {
    const iocId = Number(data?.summary?.id);
    if (!Number.isFinite(iocId) || iocId <= 0) return;
    if (!Number.isFinite(Number(tagId)) || Number(tagId) <= 0) return;
    if (iocTags.some((t) => Number(t.id) === Number(tagId))) return;

    setTagsSaving(true);
    try {
      await api.post(`/ioc/${iocId}/tags`, { tag_id: Number(tagId) });
      const selected = tagSuggestions.find((t) => Number(t.id) === Number(tagId));
      if (selected) {
        setIocTags((prev) => prev.some((t) => Number(t.id) === Number(tagId)) ? prev : [...prev, {
          id: selected.id,
          name: selected.name,
          type: selected.type,
          category: selected.category,
          is_active: selected.is_active !== false
        }]);
      }
    } catch (err) {
      console.log('[ioc-tags] add failed', err);
    } finally {
      setTagsSaving(false);
    }
  }

  async function removeIocTag(tag) {
    const iocId = Number(data?.summary?.id);
    const tagId = Number(tag?.id ?? tag);
    if (!Number.isFinite(iocId) || iocId <= 0) return;
    if (!Number.isFinite(tagId) || tagId <= 0) return;

    const tagName = String(tag?.name || 'this tag').trim() || 'this tag';
    const ok = await requestConfirm({
      title: 'Remove tag?',
      description: `Remove the analyst tag "${tagName}" from this IOC?`,
      variant: 'danger',
      confirmLabel: 'Remove'
    });
    if (!ok) return;

    setTagsSaving(true);
    try {
      await api.delete(`/ioc/${iocId}/tags/${tagId}`);
      setIocTags((prev) => prev.filter((t) => Number(t.id) !== tagId));
    } catch (err) {
      console.log('[ioc-tags] delete failed', err);
    } finally {
      setTagsSaving(false);
    }
  }

  async function hideSourceTag(ft) {
    const iocId = Number(data?.summary?.id);
    if (!Number.isFinite(iocId) || iocId <= 0 || !ft) return;
    const tag = String(ft.tag || ft.label || '').trim();
    const normalized = String(ft.normalized || tag).trim().toLowerCase();
    const explicitSources = Array.isArray(ft.sources)
      ? ft.sources.map((s) => String(s || '').trim()).filter(Boolean)
      : [];
    const singleSource = String(ft.source_name || '').trim();
    const sources = explicitSources.length
      ? [...new Set(explicitSources)]
      : (singleSource ? [singleSource] : []);
    if (!tag || !sources.length) return;

    const ok = await requestConfirm({
      title: 'Remove source tag?',
      description: 'Remove this source tag from this IOC? It will not affect other IOCs.',
      variant: 'danger',
      confirmLabel: 'Remove'
    });
    if (!ok) return;

    const prevTags = Array.isArray(data?.summary?.feed_intelligence?.tags)
      ? data.summary.feed_intelligence.tags
      : [];
    const sourceSet = new Set(sources.map((s) => s.toLowerCase()));
    const nextTags = prevTags.filter((t) => {
      const sameNorm = String(t.normalized || '').toLowerCase() === normalized;
      if (!sameNorm) return true;
      return !sourceSet.has(String(t.source_name || '').toLowerCase());
    });
    patchFeedIntelligenceTags(nextTags);
    setTagsSaving(true);
    try {
      for (const source of sources) {
        await api.post(`/ioc/${iocId}/tags/source/hide`, { tag, source });
      }
      await loadHiddenSourceTags(iocId);
    } catch (err) {
      console.log('[ioc-tags] hide source failed', err);
      patchFeedIntelligenceTags(prevTags);
      setActionToast(apiErrorMessage(err, 'Failed to hide source tag'));
    } finally {
      setTagsSaving(false);
    }
  }

  async function restoreSourceTag(item) {
    const iocId = Number(data?.summary?.id);
    if (!Number.isFinite(iocId) || iocId <= 0 || !item) return;
    const tag = String(item.tag || '').trim();
    const source = String(item.source || item.source_name || '').trim();
    if (!tag || !source) return;

    setTagsSaving(true);
    try {
      await api.post(`/ioc/${iocId}/tags/source/restore`, { tag, source });
      setHiddenSourceTags((prev) => prev.filter((h) => !(
        String(h.tag_normalized || h.tag || '').toLowerCase() === String(item.tag_normalized || item.tag || '').toLowerCase()
        && String(h.source || h.source_name || '').toLowerCase() === source.toLowerCase()
      )));
      // Soft-add restored tag into visible feed tags without full page reload
      const prevTags = Array.isArray(data?.summary?.feed_intelligence?.tags)
        ? data.summary.feed_intelligence.tags
        : [];
      const already = prevTags.some((t) => (
        String(t.normalized || t.tag || '').toLowerCase() === String(item.tag_normalized || tag).toLowerCase()
        && String(t.source_name || '').toLowerCase() === source.toLowerCase()
      ));
      if (!already) {
        patchFeedIntelligenceTags([
          ...prevTags,
          {
            tag,
            normalized: String(item.tag_normalized || tag).toLowerCase(),
            origin: 'feed',
            source_name: source
          }
        ]);
      }
    } catch (err) {
      console.log('[ioc-tags] restore source failed', err);
      setActionToast(apiErrorMessage(err, 'Failed to restore source tag'));
    } finally {
      setTagsSaving(false);
    }
  }

  const summary = data.summary;
  const threatClassModalView = useMemo(
    () => buildThreatClassificationModalState(summary),
    [summary]
  );
  const threatClassModalOptions = useMemo(
    () => mergeThreatClassificationModalOptions(threatClassOptions, summary),
    [threatClassOptions, summary]
  );
  const threatClassEditInactiveOptions = useMemo(() => {
    const current = threatClassModalView.editableSlugs;
    return current
      .filter((slug) => !threatClassModalOptions.some((o) => o.value === slug))
      .map((slug) => ({
        value: slug,
        label: `${summary?.effective_threat_classifications?.find((x) => x.value === slug)?.label
          || summary?.threat_classifications?.find((x) => x.value === slug)?.label
          || threatClassLabelFor(slug)} (Inactive)`
      }));
  }, [summary, threatClassModalOptions, threatClassLabelFor, threatClassModalView.editableSlugs]);
  const activeSources = Array.isArray(data.active_sources) ? data.active_sources : [];
  const historicalSources = Array.isArray(data.historical_sources) ? data.historical_sources : [];
  const feedMemberships = Array.isArray(data.feed_memberships) ? data.feed_memberships : [];
  const suppression = data?.suppression || { active: false };
  const suppressionActive = isSuppressionActiveRow(suppression);
  const iocStatusCard = summary ? getIocStatusCardPresentation(summary, { suppressionActive }) : null;
  const confidenceDetail = data?.confidence || summary?.confidence_detail || null;
  const confidenceCard = getIocConfidencePresentation(confidenceDetail);

  function openConfidenceEditor() {
    setConfidenceDraft(confidenceCard.effective || 'medium');
    setConfidenceReason('');
    setConfidenceError('');
    setShowConfidenceModal(true);
  }

  async function submitConfidenceOverride(clearOverride = false) {
    const iocId = Number(summary?.id);
    const observableType = String(summary?.observable_type || '').trim();
    if (!Number.isFinite(iocId) || !observableType) return;

    setConfidenceSaving(true);
    setConfidenceError('');
    try {
      const body = clearOverride
        ? { observable_type: observableType, clear_override: true, reason: confidenceReason || null }
        : { observable_type: observableType, confidence: confidenceDraft, reason: confidenceReason || null };
      const { data: patchData } = await api.patch(`/ioc/${iocId}/confidence`, body);
      if (!patchData?.success) {
        setConfidenceError(patchData?.error || 'Request failed');
        return;
      }
      setShowConfidenceModal(false);
      setConfidenceReason('');
      setActionToast(clearOverride ? 'Manual confidence override cleared' : 'IOC confidence updated');
      await load();
    } catch (err) {
      setConfidenceError(apiErrorMessage(err, 'Failed to update confidence'));
    } finally {
      setConfidenceSaving(false);
    }
  }

  async function clearConfidenceOverride() {
    await submitConfidenceOverride(true);
  }

  function openThreatClassEditor() {
    const next = buildThreatClassificationModalState(summary);
    setThreatClassDraft(next.editableSlugs);
    setThreatClassError('');
    setShowThreatClassModal(true);
  }

  async function submitThreatClassification() {
    const iocId = Number(summary?.id);
    const observableType = String(summary?.observable_type || '').trim();
    if (!Number.isFinite(iocId) || !observableType) return;

    setThreatClassSaving(true);
    setThreatClassError('');
    try {
      const payload = buildThreatClassificationSavePayload(threatClassDraft);
      const { data: patchData } = await api.patch(`/ioc/${iocId}/threat-classifications`, {
        observable_type: observableType,
        ...payload
      });
      if (!patchData?.success) {
        setThreatClassError(patchData?.error || 'Request failed');
        return;
      }
      setShowThreatClassModal(false);
      setThreatClassDraft([]);
      setActionToast('Threat classifications updated');
      await load();
    } catch (err) {
      setThreatClassError(apiErrorMessage(err, 'Failed to update threat classification'));
    } finally {
      setThreatClassSaving(false);
    }
  }

  function openThreatActorEditor() {
    setThreatActorDraft(getAnalystThreatActorIdsFromSummary(summary));
    setThreatActorError('');
    setShowThreatActorModal(true);
  }

  function openSourceEntityCatalogLink(kind, entity) {
    if (!canWrite || !summary?.id) return;
    setCatalogLinkTarget({ kind, entity });
  }

  function handleSourceEntityLinked(response) {
    const kind = catalogLinkTarget?.kind;
    // Server returns the refreshed attribution fields; no page reload needed.
    setData((prev) => (prev?.summary
      ? { ...prev, summary: mergeAttributionFields(prev.summary, response) }
      : prev));
    setCatalogLinkTarget(null);
    setActionToast(catalogLinkSuccessMessage(response, kind));
  }

  function openMalwareFamilyEditor() {
    setMalwareFamilyDraft(getAnalystMalwareFamilyIdsFromSummary(summary));
    setMalwareFamilyError('');
    setShowMalwareFamilyModal(true);
  }

  async function submitMalwareFamilies() {
    const iocId = Number(summary?.id);
    const observableType = String(summary?.observable_type || '').trim();
    if (!Number.isFinite(iocId) || !observableType) return;

    setMalwareFamilySaving(true);
    setMalwareFamilyError('');
    try {
      const { data: patchData } = await api.patch(`/ioc/${iocId}/malware-families`, {
        observable_type: observableType,
        malware_family_ids: Array.isArray(malwareFamilyDraft) ? malwareFamilyDraft : []
      });
      if (!patchData?.success) {
        setMalwareFamilyError(patchData?.error || 'Request failed');
        return;
      }
      setShowMalwareFamilyModal(false);
      setMalwareFamilyDraft([]);
      setActionToast('Malware families updated');
      await load();
    } catch (err) {
      setMalwareFamilyError(apiErrorMessage(err, 'Failed to update malware families'));
    } finally {
      setMalwareFamilySaving(false);
    }
  }

  async function submitThreatActor() {
    const iocId = Number(summary?.id);
    const observableType = String(summary?.observable_type || '').trim();
    if (!Number.isFinite(iocId) || !observableType) return;

    setThreatActorSaving(true);
    setThreatActorError('');
    try {
      const body = {
        observable_type: observableType,
        threat_actor_ids: Array.isArray(threatActorDraft) ? threatActorDraft : []
      };
      const { data: patchData } = await api.patch(`/ioc/${iocId}/threat-actors`, body);
      if (!patchData?.success) {
        setThreatActorError(patchData?.error || 'Request failed');
        return;
      }
      setShowThreatActorModal(false);
      setThreatActorDraft([]);
      setActionToast('Threat actors updated');
      await load();
    } catch (err) {
      setThreatActorError(apiErrorMessage(err, 'Failed to update threat actors'));
    } finally {
      setThreatActorSaving(false);
    }
  }

  function openExpirationAction(type, membershipId = null, src = null) {
    const preset = IOC_EXPIRATION_ACTION_PRESETS[type];
    if (!preset) return;
    setActionError('');
    setActionRefreshWarn('');
    setActionReason('');
    setActionExpireAt('');
    if (preset.requiresExpirationPolicy) {
      setActionExpirationPolicy('expire_after_days');
      setActionExpireDays('30');
    }
    setPendingAction({
      type,
      membershipId,
      targetIocId: src?.publisher_ioc_id || null,
      targetObservableType: src?.publisher_observable_type || null,
      ...preset
    });
  }

  function cancelExpirationAction() {
    if (actionLoading) return;
    setPendingAction(null);
    setActionReason('');
    setActionExpireAt('');
    setActionExpirationPolicy('expire_after_days');
    setActionExpireDays('30');
    setActionError('');
    setActionRefreshWarn('');
  }

  function applyMutationToLocalState(patchData) {
    if (!patchData) return;
    setData((prev) => {
      const next = { ...prev };
      if (patchData.ioc && next.summary) {
        next.summary = { ...next.summary, ...patchData.ioc };
      }
      if (patchData.membership && Array.isArray(next.feed_memberships)) {
        next.feed_memberships = next.feed_memberships.map((m) => (
          Number(m.id) === Number(patchData.membership.id) ? { ...m, ...patchData.membership } : m
        ));
      }
      return next;
    });
  }

  async function confirmExpirationAction() {
    if (!pendingAction || actionLoading || !summary) return;

    const iocId = Number(summary.id);
    if (!Number.isFinite(iocId)) return;

    const reason = String(actionReason || '').trim();
    if (pendingAction.requiresReason && !reason) {
      setActionError('Reason is required');
      return;
    }

    let manualExpiresAt = null;
    if (pendingAction.requiresDate) {
      if (!actionExpireAt) {
        setActionError('Expire date/time is required');
        return;
      }
      const iso = systemLocalInputToUtcIso(actionExpireAt);
      if (!iso) {
        setActionError('Enter a valid date/time');
        return;
      }
      if (Date.parse(iso) <= Date.now()) {
        setActionError('Expire date/time must be in the future');
        return;
      }
      manualExpiresAt = iso;
    }

    if (pendingAction.requiresExpirationPolicy) {
      const policy = String(actionExpirationPolicy || '').trim();
      if (!policy) {
        setActionError('Expiration policy is required');
        return;
      }
      if (policy === 'expire_after_days') {
        const days = Number(actionExpireDays);
        if (!Number.isInteger(days) || days < 1) {
          setActionError('Expire after days must be a positive integer');
          return;
        }
      }
      if (policy === 'custom_date') {
        if (!actionExpireAt) {
          setActionError('Custom expire date is required');
          return;
        }
        const iso = systemLocalInputToUtcIso(actionExpireAt);
        if (!iso) {
          setActionError('Enter a valid custom expire date');
          return;
        }
        if (Date.parse(iso) <= Date.now()) {
          setActionError('Custom expire date must be in the future');
          return;
        }
      }
    }

    setActionLoading(true);
    setActionError('');
    setActionRefreshWarn('');

    const observableType = summary.observable_type;
    const membershipIocId = Number(pendingAction.targetIocId || summary.id);
    const membershipType = pendingAction.targetObservableType || observableType;
    let patchData = null;

    try {
      const { type, membershipId } = pendingAction;
      if (type === 'expire_ioc') {
        const { data } = await api.patch(`/ioc/${iocId}/status-override`, {
          observable_type: observableType,
          manual_status_override: true,
          manual_status: 'expired',
          reason
        });
        patchData = data;
      } else if (type === 'reactivate_ioc') {
        const payload = {
          observable_type: observableType,
          manual_status_override: true,
          manual_status: 'active',
          reason,
          expiration_policy: actionExpirationPolicy
        };
        if (actionExpirationPolicy === 'expire_after_days') {
          payload.expire_days = Number(actionExpireDays);
        }
        if (actionExpirationPolicy === 'custom_date') {
          payload.expires_at = systemLocalInputToUtcIso(actionExpireAt);
        }
        const { data } = await api.patch(`/ioc/${iocId}/status-override`, payload);
        patchData = data;
      } else if (type === 'custom_expire_ioc') {
        const { data } = await api.patch(`/ioc/${iocId}/status-override`, {
          observable_type: observableType,
          manual_status_override: true,
          manual_status: 'active',
          manual_expires_at: manualExpiresAt,
          reason
        });
        patchData = data;
      } else if (type === 'clear_ioc_override') {
        const { data } = await api.patch(`/ioc/${iocId}/status-override`, {
          observable_type: observableType,
          manual_status_override: false,
          reason: reason || null
        });
        patchData = data;
      } else if (type === 'expire_membership' && membershipId) {
        const { data } = await api.patch(`/ioc/${membershipIocId}/feed-memberships/${membershipId}/expiration-override`, {
          observable_type: membershipType,
          override_enabled: true,
          override_status: 'expired',
          reason
        });
        patchData = data;
      } else if (type === 'reactivate_membership' && membershipId) {
        const { data } = await api.patch(`/ioc/${membershipIocId}/feed-memberships/${membershipId}/expiration-override`, {
          observable_type: membershipType,
          override_enabled: true,
          override_status: 'active',
          override_expires_at: null,
          reason
        });
        patchData = data;
      } else if (type === 'custom_expire_membership' && membershipId) {
        const { data } = await api.patch(`/ioc/${membershipIocId}/feed-memberships/${membershipId}/expiration-override`, {
          observable_type: membershipType,
          override_enabled: true,
          override_expires_at: manualExpiresAt,
          override_status: null,
          reason
        });
        patchData = data;
      } else if (type === 'clear_membership_override' && membershipId) {
        const { data } = await api.patch(`/ioc/${membershipIocId}/feed-memberships/${membershipId}/expiration-override`, {
          observable_type: membershipType,
          override_enabled: false,
          reason: reason || null
        });
        patchData = data;
      }
    } catch (err) {
      setActionError(apiErrorMessage(err, 'Request failed'));
      return;
    } finally {
      setActionLoading(false);
    }

    if (!isApiMutationSuccess(patchData)) {
      setActionError(patchData?.error || 'Request failed');
      return;
    }

    applyMutationToLocalState(patchData);
    setPendingAction(null);
    setActionReason('');
    setActionExpireAt('');
    setActionToast(
      patchData?.noop
        ? (patchData.message || 'No change required')
        : (pendingAction.successToast || 'Updated')
    );

    const refreshed = await load();
    if (!refreshed?.ok) {
      setActionRefreshWarn('Action succeeded but refreshing IOC details failed. Displayed values are from the server response.');
    } else {
      setActionRefreshWarn('');
    }
  }
  const displayObservable = summary?.observable || '-';
  const observableType = String(summary?.observable_type || '').toLowerCase();
  const isHashObservable = FILE_HASH_TYPES.has(observableType);
  const fileInfo = summary?.file_information || null;
  const hasMeaningfulFileInfo = Boolean(fileInfo && Object.values(fileInfo).some((v) => {
    if (v == null) return false;
    const t = String(v).trim();
    return t && t !== "-";
  }));

  const visibleTabs = IOC_DETAIL_TABS.filter((t) => !t.adminOnly || isAdmin);
  const intelligenceTabActive = activeTab === 'intelligence';
  const auditTabActive = activeTab === 'audit' && isAdmin;

  return (
    <AppShell>
      <section style={{ border: '1px solid #334155', borderRadius: 12, background: '#0f172a', padding: 16 }}>
        <IocHeader
          observable={displayObservable}
          statusBadge={summary ? iocStatusBadge(suppressionActive ? 'false_positive' : summary.status) : null}
          ui={ui}
          showMarkFalsePositive={Boolean(summary && !suppressionActive && isAdmin)}
          showDelete={Boolean(summary && isAdmin)}
          onMarkFalsePositive={() => { setShowSuppressModal(true); setSuppressError(''); setSuppressHashScope('file'); }}
          onDelete={() => { setShowDeleteModal(true); setDeleteConfirmText(''); setDeleteError(''); }}
          onBack={() => navigate('/ioc')}
          onRefresh={() => load().catch(() => {})}
          watchlistControl={summary ? (
            <WatchlistStarButton
              watchlisted={watchlisted}
              pending={watchlistPending}
              onToggle={toggleWatchlistDetail}
              size="lg"
            />
          ) : null}
        />

        {!isAdmin ? (
          <div style={{ marginBottom: 12, padding: '10px 12px', borderRadius: 8, border: '1px solid #475569', color: '#cbd5e1', background: 'rgba(100,116,139,0.15)', fontSize: 13 }}>
            Readonly users can view suppression status but cannot modify it.
          </div>
        ) : null}

        {actionToast ? <div style={{ ...ui.banner, marginBottom: 12 }}>{actionToast}</div> : null}
        {actionRefreshWarn ? (
          <div style={{ padding: '8px 12px', borderRadius: 8, border: '1px solid #854d0e', color: '#fcd34d', background: 'rgba(120,53,15,0.2)', fontSize: 13, marginBottom: 12 }}>
            {actionRefreshWarn}
          </div>
        ) : null}
        {(!loading && summary && aliasNotice) ? (
          <div style={{ marginBottom: 12, padding: '10px 12px', borderRadius: 8, border: '1px solid #1e3a5f', color: '#bfdbfe', background: 'rgba(30,58,95,0.35)', fontSize: 13 }}>
            {aliasNotice}
            <button
              type="button"
              onClick={() => {
                const next = new URLSearchParams(searchParams);
                next.delete('alias_notice');
                setSearchParams(next, { replace: true });
              }}
              style={{ marginLeft: 10, border: 'none', background: 'transparent', color: '#93c5fd', cursor: 'pointer', textDecoration: 'underline', fontSize: 12 }}
            >
              Dismiss
            </button>
          </div>
        ) : null}

        {loading ? <div>Loading...</div> : !summary ? (
          <div style={{ padding: 12, border: '1px solid #334155', borderRadius: 10 }}>No IOC detail found.</div>
        ) : (
          <>
            {suppressionActive ? (
              <div style={{ marginBottom: 14, padding: 14, borderRadius: 10, border: '1px solid #166534', background: 'rgba(34,197,94,0.08)' }}>
                <div style={{ fontWeight: 700, color: '#86efac', marginBottom: 8 }}>This IOC is marked as False Positive / Suppressed.</div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10, fontSize: 13, color: '#cbd5e1' }}>
                  <div><span style={{ color: '#94a3b8' }}>Reason:</span> {suppression.reason || '—'}</div>
                  <div><span style={{ color: '#94a3b8' }}>Created by:</span> {suppression.created_by || '—'}</div>
                  <div><span style={{ color: '#94a3b8' }}>Created at:</span> {formatUserDateTime(suppression.created_at)}</div>
                  <div><span style={{ color: '#94a3b8' }}>Expires at:</span> {suppression.expires_at ? formatUserDateTime(suppression.expires_at) : 'Never'}</div>
                  <div>
                    <span style={{ color: '#94a3b8' }}>Scope:</span>{' '}
                    {suppression?.suppression_scope?.kind === 'file'
                      ? (
                        <>
                          File
                          {Number(suppression.suppression_scope.known_hash_count) > 0
                            ? ` · Known hashes: ${Number(suppression.suppression_scope.known_hash_count)}`
                            : (Array.isArray(suppression.known_hashes) && suppression.known_hashes.length
                              ? ` · Known hashes: ${suppression.known_hashes.length}`
                              : '')}
                        </>
                      )
                      : (suppression?.suppression_scope?.label
                        || (['md5', 'sha1', 'sha256'].includes(String(suppression?.ioc_type || summary?.observable_type || '').toLowerCase())
                          ? 'Exact hash'
                          : 'Exact observable'))}
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 10, marginTop: 12, flexWrap: 'wrap' }}>
                  <button type="button" style={ui.btn} onClick={() => navigate(`/operations/ioc-suppressions?search=${encodeURIComponent(summary.observable || '')}`)}>Manage suppression</button>
                  {isAdmin ? (
                    <button type="button" style={ui.btn} onClick={() => { setShowRemoveConfirm(true); setRemoveError(''); }}>Disable suppression</button>
                  ) : null}
                </div>
              </div>
            ) : null}

            <IocDetailTabBar tabs={visibleTabs} activeTab={activeTab} onChange={setActiveTab} />

            {activeTab === 'overview' ? (
              <div id="ioc-tab-panel-overview" role="tabpanel" aria-labelledby="ioc-tab-overview" tabIndex={0} style={{ display: 'grid', gap: 14 }}>
                <IocStatusSummary
                  presentation={iocStatusCard}
                  renderBadge={iocStatusBadge}
                  ui={ui}
                  isAdmin={isAdmin}
                  actionLoading={actionLoading}
                  onAction={openExpirationAction}
                />

                {activeSources.length || historicalSources.length ? (
                  <div style={{ display: 'grid', gap: 14 }}>
                    <ActiveSourcesTable
                      activeSources={activeSources}
                      sourceColorIndex={sourceColorIndex}
                      SourceBadge={SourceBadge}
                      iocSourceTypeLabel={iocSourceTypeLabel}
                      iocSourceStatusBadge={iocSourceStatusBadge}
                      isAdmin={isAdmin}
                      actionLoading={actionLoading}
                      onMembershipAction={(type, membershipId, src) => {
                        if (type === 'remove_manual_source') openSourceRemoval(src);
                        else openExpirationAction(type, membershipId, src);
                      }}
                    />

                    {historicalSources.length ? (
                      <div style={{ padding: 14, border: '1px solid #334155', borderRadius: 10, background: '#111827' }}>
                        <div style={{ fontWeight: 700, color: '#e2e8f0', marginBottom: 10 }}>Historical / Inactive Sources</div>
                        <div style={{ overflowX: 'auto' }}>
                          <table width="100%" cellPadding="8" style={{ borderCollapse: 'collapse', fontSize: 12, color: '#e2e8f0' }}>
                            <thead>
                              <tr style={{ textAlign: 'left', borderBottom: '1px solid #334155', color: '#94a3b8' }}>
                                <th>Source</th><th>Reported as</th><th>Type</th><th>Status</th>
                                <th title={IOC_SOURCE_TIMESTAMP_PRESENTATION.first.tooltip}>{IOC_SOURCE_TIMESTAMP_PRESENTATION.first.label}</th>
                                <th title={IOC_SOURCE_TIMESTAMP_PRESENTATION.lastSeen.tooltip}>{IOC_SOURCE_TIMESTAMP_PRESENTATION.lastSeen.label}</th>
                                <th>Purged at</th><th>Reason</th>
                              </tr>
                            </thead>
                            <tbody>
                              {historicalSources.map((src) => (
                                <tr key={src.id} style={{ borderBottom: '1px solid #1e293b' }}>
                                  <td><SourceBadge index={sourceColorIndex} label={src.name} /></td>
                                  <td title={src.publisher_observable || undefined}>{reportedAsLabel(src)}</td>
                                  <td>{iocSourceTypeLabel(src)}</td>
                                  <td>{iocSourceStatusBadge(src)}</td>
                                  <td>{formatIocDetailDateTime(src.first_seen_at)}</td>
                                  <td>{formatIocDetailDateTime(src.last_seen_in_source || src.last_seen_at)}</td>
                                  <td>{formatIocDetailDateTime(src.purged_at)}</td>
                                  <td>{src.description || src.purge_reason || '—'}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    ) : null}
                  </div>
                ) : feedMemberships.length ? (
                  <div style={{ padding: 14, border: '1px solid #334155', borderRadius: 10, background: '#111827' }}>
                    <div style={{ fontWeight: 700, color: '#e2e8f0', marginBottom: 10 }}>Feed Sources</div>
                    <div style={{ fontSize: 13, color: '#94a3b8' }}>Source details are loading or unavailable.</div>
                  </div>
                ) : null}

                <IocSummaryStrip summary={summary} />

                <IocTimestampCards
                  summary={summary}
                  activeSources={activeSources}
                  historicalSources={historicalSources}
                />

                <IocMetadataCards
                  confidenceCard={confidenceCard}
                  summary={summary}
                  canWrite={canWrite}
                  onEditConfidence={openConfidenceEditor}
                  onEditThreatClass={openThreatClassEditor}
                  onEditThreatActor={openThreatActorEditor}
                  onEditMalwareFamily={openMalwareFamilyEditor}
                  onLinkSourceEntity={openSourceEntityCatalogLink}
                  ThreatClassificationBadges={ThreatClassificationBadges}
                  ThreatActorBadges={ThreatActorBadges}
                  MalwareFamilyBadges={MalwareFamilyBadges}
                />

                <div style={{ padding: 12, border: '1px solid #334155', borderRadius: 10, background: '#111827' }}>
                  <div style={{ fontSize: 13, marginBottom: 8, color: '#94a3b8' }}>Tags</div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                    {(() => {
                      // Direct row: analyst + source tags. Threat Library context tags render below.
                      const { manual, feed } = buildIocTagBadges({
                        manualTags: iocTags,
                        feedTags: summary?.feed_intelligence?.tags || [],
                        contextTags: iocContextTags
                      });
                      const hasTags = manual.length > 0 || feed.length > 0;
                      return (
                        <>
                          {manual.map((tag) => (
                              <span
                                key={tag.key}
                                title={tag.title}
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: 5,
                                  padding: '3px 8px',
                                  borderRadius: 999,
                                  border: '1px solid #92400e',
                                  fontSize: 12,
                                  color: '#fbbf24',
                                  background: 'rgba(146,64,14,0.12)'
                                }}
                              >
                                {tag.label}
                                <button
                                  type="button"
                                  onClick={() => removeIocTag({ id: tag.id, name: tag.label }).catch(() => {})}
                                  title="Remove tag"
                                  aria-label={`Remove ${tag.label}`}
                                  style={{ padding: 0, border: 'none', background: 'transparent', color: '#a16207', cursor: tagsSaving ? 'wait' : 'pointer', lineHeight: 1, fontSize: 14 }}
                                  disabled={tagsSaving}
                                >
                                  ×
                                </button>
                              </span>
                          ))}
                          {feed.map((ft) => (
                            <span
                              key={ft.key}
                              title={ft.title}
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: 5,
                                padding: '3px 8px',
                                borderRadius: 999,
                                border: '1px solid #1e40af',
                                fontSize: 12,
                                color: '#93c5fd',
                                background: 'rgba(30,64,175,0.12)'
                              }}
                            >
                              {ft.label}
                              {canWrite ? (
                                <button
                                  type="button"
                                  onClick={() => hideSourceTag({
                                    tag: ft.label,
                                    label: ft.label,
                                    normalized: ft.normalized,
                                    sources: ft.sources
                                  }).catch(() => {})}
                                  title="Remove this source tag from this IOC"
                                  aria-label={`Hide source tag ${ft.label}`}
                                  style={{ padding: 0, border: 'none', background: 'transparent', color: '#60a5fa', cursor: tagsSaving ? 'wait' : 'pointer', lineHeight: 1, fontSize: 14 }}
                                  disabled={tagsSaving}
                                >
                                  ×
                                </button>
                              ) : null}
                            </span>
                          ))}
                          {!hasTags ? <span style={{ color: '#64748b', fontSize: 12 }}>No tags</span> : null}
                        </>
                      );
                    })()}

                    <div style={{ position: 'relative' }} ref={tagDropdownRef}>
                      <button type="button" onClick={() => setTagDropdownOpen((v) => !v)} disabled={tagsSaving}>
                        + Add Tag {tagsLoading || tagsSaving ? '…' : ''}
                      </button>

                      {tagDropdownOpen ? (
                        <div style={{ position: 'absolute', top: 'calc(100% + 6px)', left: 0, width: 260, border: '1px solid #334155', borderRadius: 10, background: '#0b1220', zIndex: 30, padding: 8, overflow: 'hidden' }}>
                          <input
                            value={tagSearch}
                            onChange={(e) => setTagSearch(e.target.value)}
                            placeholder="Search tag..."
                            autoFocus
                            style={{ width: '100%', marginBottom: 8, padding: '8px 10px', borderRadius: 8, border: '1px solid #475569', background: '#020617', color: '#e2e8f0', boxSizing: 'border-box' }}
                          />
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, height: TAG_PICKER_LIST_HEIGHT, overflow: 'hidden' }}>
                            {tagsLoading ? (
                              <div style={{ color: '#94a3b8', fontSize: 12, padding: '4px 2px' }}>Loading…</div>
                            ) : tagSuggestions.map((t) => (
                              <button
                                key={`opt-tag-${t.id}`}
                                type="button"
                                onClick={() => addIocTag(t.id).catch(() => {})}
                                disabled={tagsSaving}
                                style={{
                                  textAlign: 'left',
                                  border: '1px solid #334155',
                                  borderRadius: 8,
                                  padding: '6px 8px',
                                  minHeight: TAG_PICKER_ITEM_HEIGHT,
                                  boxSizing: 'border-box',
                                  background: '#111827',
                                  color: '#e5e7eb',
                                  cursor: tagsSaving ? 'wait' : 'pointer',
                                  flex: '0 0 auto'
                                }}
                              >
                                {t.name}
                              </button>
                            ))}
                            {!tagsLoading && !tagSuggestions.length && !String(tagSearch || '').trim() ? (
                              <div style={{ color: '#94a3b8', fontSize: 12, padding: '4px 2px' }}>No tags available</div>
                            ) : null}
                            {!tagsLoading && !tagSuggestions.length && String(tagSearch || '').trim() ? (
                              <div style={{ color: '#94a3b8', fontSize: 12, padding: '4px 2px' }}>No tag found</div>
                            ) : null}
                          </div>
                        </div>
                      ) : null}
                    </div>
                  </div>
                  {(() => {
                    const { context } = buildIocTagBadges({
                      manualTags: iocTags,
                      feedTags: summary?.feed_intelligence?.tags || [],
                      contextTags: iocContextTags
                    });
                    if (!context.length) return null;
                    return (
                      <div data-testid="ioc-threat-context-tags" style={{ marginTop: 10 }}>
                        <div
                          style={{ fontSize: 11, marginBottom: 6, color: '#64748b' }}
                          title="Tags of Threat Library reports linked to this IOC: report context unless the report's evidence for this IOC names the tag. Manage them on the report."
                        >
                          Threat Context
                        </div>
                        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                          {context.map((ct) => {
                            const firstReport = ct.reports[0];
                            const chipStyle = {
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: 5,
                              padding: '3px 8px',
                              borderRadius: 999,
                              border: '1px dashed #0f766e',
                              fontSize: 12,
                              color: '#5eead4',
                              background: 'rgba(15,118,110,0.12)',
                              textDecoration: 'none'
                            };
                            return firstReport?.id ? (
                              <Link
                                key={ct.key}
                                to={`/threat-intelligence/threat-library/${firstReport.id}`}
                                title={ct.title}
                                data-tag-origin="threat_library"
                                style={chipStyle}
                              >
                                {ct.label}
                                {ct.reports.length > 1 ? (
                                  <span style={{ fontSize: 10, color: '#2dd4bf' }}>×{ct.reports.length}</span>
                                ) : null}
                              </Link>
                            ) : (
                              <span key={ct.key} title={ct.title} data-tag-origin="threat_library" style={chipStyle}>
                                {ct.label}
                              </span>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })()}
                  {canWrite && hiddenSourceTags.length > 0 ? (
                    <div style={{ marginTop: 10 }}>
                      <button
                        type="button"
                        onClick={() => setShowHiddenSourceTags((v) => !v)}
                        style={ui.btnCompact}
                      >
                        {showHiddenSourceTags ? 'Hide' : 'Restore'} source tags ({hiddenSourceTags.length})
                      </button>
                      {showHiddenSourceTags ? (
                        <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
                          {hiddenSourceTags.map((h) => (
                            <div
                              key={`hidden-${h.tag_normalized || h.tag}-${h.source || h.source_name}`}
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'space-between',
                                gap: 8,
                                padding: '6px 8px',
                                borderRadius: 8,
                                border: '1px dashed #334155',
                                background: '#0b1220'
                              }}
                            >
                              <div style={{ minWidth: 0 }}>
                                <div style={{ color: '#64748b', fontSize: 12, textDecoration: 'line-through' }}>{h.tag}</div>
                                <div style={{ color: '#475569', fontSize: 11 }}>{h.source || h.source_name}</div>
                              </div>
                              <button
                                type="button"
                                disabled={tagsSaving}
                                onClick={() => restoreSourceTag(h).catch(() => {})}
                                style={{ fontSize: 11, whiteSpace: 'nowrap' }}
                              >
                                Restore
                              </button>
                            </div>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>

                {(() => {
                  const ai = data?.analyst_intelligence_summary;
                  if (!ai || !ai.total_count) return null;
                  const maliciousCnt = ai.supports_malicious_count || 0;
                  const benignCnt = ai.supports_benign_count || 0;
                  const reviewCnt = ai.needs_review_count || 0;
                  const contextCnt = ai.context_only_count || 0;
                  return (
                    <div style={{ padding: 12, border: '1px solid #334155', borderRadius: 10, background: '#111827' }}>
                      <div style={{ fontSize: 13, marginBottom: 8, color: '#94a3b8' }}>Analyst Intelligence</div>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                        <span style={{ fontSize: 12, color: '#94a3b8' }}>{ai.total_count} entr{ai.total_count !== 1 ? 'ies' : 'y'}</span>
                        {maliciousCnt > 0 && (
                          <span style={{ padding: '2px 8px', borderRadius: 999, fontSize: 11, fontWeight: 700, background: '#450a0a', color: '#fca5a5', border: '1px solid #7f1d1d' }}>
                            {maliciousCnt} malicious
                          </span>
                        )}
                        {benignCnt > 0 && (
                          <span style={{ padding: '2px 8px', borderRadius: 999, fontSize: 11, fontWeight: 700, background: '#052e16', color: '#86efac', border: '1px solid #166534' }}>
                            {benignCnt} benign
                          </span>
                        )}
                        {reviewCnt > 0 && (
                          <span style={{ padding: '2px 8px', borderRadius: 999, fontSize: 11, fontWeight: 700, background: '#422006', color: '#fbbf24', border: '1px solid #92400e' }}>
                            {reviewCnt} needs review
                          </span>
                        )}
                        {contextCnt > 0 && (
                          <span style={{ padding: '2px 8px', borderRadius: 999, fontSize: 11, background: '#1e293b', color: '#94a3b8', border: '1px solid #334155' }}>
                            {contextCnt} context only
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })()}

              </div>
            ) : null}

            {activeTab === 'intelligence' ? (
              <div id="ioc-tab-panel-intelligence" role="tabpanel" aria-labelledby="ioc-tab-intelligence" tabIndex={0}>
                <IntelligenceTabPanel
                  iocId={summary.id}
                  iocValue={summary.observable}
                  iocType={summary.observable_type}
                  active={intelligenceTabActive}
                  canWrite={canWrite}
                  isAdmin={isAdmin}
                  formatUserDateTime={formatUserDateTime}
                  isRdapEligible={isRdapEligibleObservable(summary.observable, summary.observable_type).eligible}
                  isHashObservable={isHashObservable}
                  hasMeaningfulFileInfo={hasMeaningfulFileInfo}
                  fileInformation={summary.file_information}
                  fileArtifact={data.file_artifact || null}
                  VirusTotalEnrichmentCard={VirusTotalEnrichmentCard}
                  IpEnrichmentCard={IpEnrichmentCard}
                  AbuseIpdbEnrichmentCard={AbuseIpdbEnrichmentCard}
                  UrlscanEnrichmentCard={UrlscanEnrichmentCard}
                  RdapEnrichmentCard={RdapEnrichmentCard}
                  SpamhausDropEnrichmentCard={SpamhausDropEnrichmentCard}
                />
              </div>
            ) : null}

            {activeTab === 'audit' && isAdmin ? (
              <div id="ioc-tab-panel-audit" role="tabpanel" aria-labelledby="ioc-tab-audit" tabIndex={0}>
                <IocAuditHistoryPanel iocId={summary.id} enabled={auditTabActive} />
              </div>
            ) : null}
          </>
        )}
      </section>

      <IocExpirationActionModal
        pending={pendingAction}
        reason={actionReason}
        onReasonChange={setActionReason}
        expireAt={actionExpireAt}
        onExpireAtChange={setActionExpireAt}
        expirationPolicy={actionExpirationPolicy}
        onExpirationPolicyChange={setActionExpirationPolicy}
        expireDays={actionExpireDays}
        onExpireDaysChange={setActionExpireDays}
        loading={actionLoading}
        error={actionError}
        onCancel={cancelExpirationAction}
        onConfirm={() => confirmExpirationAction().catch(() => {})}
        ui={ui}
      />

      {showSuppressModal ? (
        <ModalOverlay onClose={() => !suppressSaving && setShowSuppressModal(false)}>
          <h3 style={{ marginTop: 0, color: '#f1f5f9' }}>Mark IOC as False Positive</h3>
          <div style={{ display: 'grid', gap: 12 }}>
            <div><span style={ui.label}>IOC value</span><input readOnly value={summary?.observable || ''} style={{ ...ui.input, overflowWrap: 'anywhere', wordBreak: 'break-all' }} /></div>
            <div><span style={ui.label}>IOC type</span><input readOnly value={summary?.observable_type || ''} style={ui.input} /></div>
            <div>
              <span style={ui.label}>Scope</span>
              <input readOnly value="Global suppression" style={ui.input} />
              <span style={ui.helper}>Source-specific suppression is not available in this phase.</span>
            </div>
            {(['md5', 'sha1', 'sha256'].includes(String(summary?.observable_type || '').toLowerCase())
              && Array.isArray(data?.file_artifact?.known_hashes)
              && data.file_artifact.known_hashes.length > 0) ? (
              <div>
                <span style={ui.label}>Hash suppression scope</span>
                <div style={{ display: 'grid', gap: 8, marginTop: 6 }}>
                  <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', color: '#e2e8f0', fontSize: 13 }}>
                    <input type="radio" name="detail-hash-scope" checked={suppressHashScope === 'file'} onChange={() => setSuppressHashScope('file')} disabled={suppressSaving} />
                    <span>
                      <strong>Entire file</strong> — suppress all {data.file_artifact.known_hashes.length} verified known hashes for this canonical file
                      (recommended when the whole binary is a false positive).
                    </span>
                  </label>
                  <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', color: '#e2e8f0', fontSize: 13 }}>
                    <input type="radio" name="detail-hash-scope" checked={suppressHashScope === 'exact'} onChange={() => setSuppressHashScope('exact')} disabled={suppressSaving} />
                    <span>
                      <strong>This hash only</strong> — suppress only this {String(summary.observable_type).toUpperCase()}.
                    </span>
                  </label>
                </div>
              </div>
            ) : null}
            <div>
              <span style={ui.label}>Reason</span>
              <textarea value={suppressReason} onChange={(e) => setSuppressReason(e.target.value)} style={ui.textarea} placeholder="Why is this IOC a false positive?" disabled={suppressSaving} />
            </div>
            <SuppressionExpirationFields ui={ui} preset={suppressPreset} setPreset={setSuppressPreset} customDate={suppressCustomDate} setCustomDate={setSuppressCustomDate} disabled={suppressSaving} />
            {suppressError ? <div style={{ color: '#fca5a5', fontSize: 13 }}>{suppressError}</div> : null}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button type="button" style={ui.btn} onClick={() => setShowSuppressModal(false)} disabled={suppressSaving}>Cancel</button>
              <button type="button" style={ui.btnPrimary} onClick={() => submitSuppress().catch(() => {})} disabled={suppressSaving}>{suppressSaving ? 'Saving…' : 'Suppress IOC'}</button>
            </div>
          </div>
        </ModalOverlay>
      ) : null}

      {showRemoveConfirm ? (
        <ModalOverlay onClose={() => !removeSaving && setShowRemoveConfirm(false)}>
          <h3 style={{ marginTop: 0, color: '#f1f5f9' }}>Disable suppression</h3>
          <p style={ui.modalSub}>Disable this suppression? It will no longer prevent matching activity, but the record will be kept.</p>
          {removeError ? <div style={{ color: '#fca5a5', fontSize: 13, marginBottom: 10 }}>{removeError}</div> : null}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" style={ui.btn} onClick={() => setShowRemoveConfirm(false)} disabled={removeSaving}>Cancel</button>
            <button type="button" style={ui.btn} onClick={() => submitDisableSuppression().catch(() => {})} disabled={removeSaving}>{removeSaving ? 'Disabling…' : 'Disable suppression'}</button>
          </div>
        </ModalOverlay>
      ) : null}

      {pendingSourceRemoval ? (
        <ModalOverlay
          size="sm"
          title={`Remove IOC from ${pendingSourceRemoval.sourceName}?`}
          onClose={cancelSourceRemoval}
          initialFocus="cancel"
          footer={(
            <>
              <button
                type="button"
                className={buttonClassName({ variant: 'secondary' })}
                data-modal-cancel
                onClick={cancelSourceRemoval}
                disabled={sourceRemovalLoading}
              >
                Cancel
              </button>
              <button
                type="button"
                className={buttonClassName({ variant: 'danger' })}
                onClick={() => submitSourceRemoval().catch(() => {})}
                disabled={sourceRemovalLoading}
              >
                {sourceRemovalLoading ? 'Removing…' : 'Remove from source'}
              </button>
            </>
          )}
        >
          <p style={{ color: '#cbd5e1', fontSize: 13, marginBottom: 10 }}>
            This removes the active association between this IOC and the{' '}
            <b style={{ color: '#e2e8f0' }}>{pendingSourceRemoval.sourceName}</b> source.
          </p>
          <p style={{ color: '#cbd5e1', fontSize: 13, marginBottom: pendingSourceRemoval.isLastActiveSource ? 10 : 0 }}>
            The IOC itself and its source history will not be deleted.
          </p>
          {pendingSourceRemoval.isLastActiveSource ? (
            <div style={{ padding: '10px 12px', borderRadius: 8, border: '1px solid #854d0e', background: 'rgba(120,53,15,0.18)', color: '#fcd34d', fontSize: 13 }}>
              After removal, this IOC will have no active sources and its effective status will be recalculated.
            </div>
          ) : null}
          {sourceRemovalError ? <div role="alert" style={{ marginTop: 10, color: '#fca5a5', fontSize: 13 }}>{sourceRemovalError}</div> : null}
        </ModalOverlay>
      ) : null}

      {showDeleteModal ? (
        <ModalOverlay
          size="sm"
          title="Delete IOC Record"
          onClose={() => !deleteLoading && (setShowDeleteModal(false), setDeleteConfirmText(''), setDeleteError(''))}
          initialFocus="cancel"
          footer={(
            <>
              <button
                type="button"
                className={buttonClassName({ variant: 'secondary' })}
                data-modal-cancel
                onClick={() => { setShowDeleteModal(false); setDeleteConfirmText(''); setDeleteError(''); }}
                disabled={deleteLoading}
              >
                Cancel
              </button>
              <button
                type="button"
                className={buttonClassName({ variant: 'dangerSolid' })}
                onClick={() => submitDeleteIoc().catch(() => {})}
                disabled={deleteLoading || deleteConfirmText.trim().toLowerCase() !== 'delete'}
              >
                {deleteLoading ? 'Deleting…' : 'Delete IOC Record'}
              </button>
            </>
          )}
        >
          <p style={{ color: '#cbd5e1', fontSize: 13, marginBottom: 4 }}>Permanently delete this IOC record?</p>
          <div style={{ padding: '10px 12px', borderRadius: 8, border: '1px solid #334155', background: '#0f172a', fontFamily: "'JetBrains Mono', monospace", fontSize: 13, color: '#e2e8f0', marginBottom: 12, overflowWrap: 'anywhere' }}>{summary?.observable}</div>
          <p style={{ color: '#cbd5e1', fontSize: 13, marginBottom: 12 }}>This is a <b style={{ color: '#fca5a5' }}>global IOC deletion</b> and is different from removing the IOC from an individual source. It removes the IOC from active IOC operations and correlation lookup. This is intended for incorrectly imported or mistakenly added IOCs.</p>
          <div style={{ marginBottom: 4 }}>
            <label htmlFor="delete-ioc-confirm-input" style={{ display: 'block', fontSize: 12, color: '#94a3b8', marginBottom: 6 }}>To confirm, type: <span style={{ color: '#fca5a5', fontFamily: 'monospace' }}>delete</span></label>
            <input
              id="delete-ioc-confirm-input"
              type="text"
              value={deleteConfirmText}
              onChange={(e) => setDeleteConfirmText(e.target.value)}
              placeholder="delete"
              disabled={deleteLoading}
              style={{ width: '100%', boxSizing: 'border-box', padding: '8px 10px', borderRadius: 6, border: '1px solid #475569', background: '#0f172a', color: '#e2e8f0', fontSize: 13, outline: 'none' }}
            />
          </div>
          {deleteError ? <div role="alert" style={{ marginTop: 10, color: '#fca5a5', fontSize: 13 }}>{deleteError}</div> : null}
        </ModalOverlay>
      ) : null}

      {showConfidenceModal ? (
        <ModalOverlay onClose={() => !confidenceSaving && setShowConfidenceModal(false)}>
          <h3 style={{ marginTop: 0, color: '#f1f5f9' }}>Edit IOC confidence</h3>
          <div style={{ display: 'grid', gap: 12 }}>
            <div>
              <span style={ui.label}>Confidence</span>
              <select
                value={confidenceDraft}
                onChange={(e) => setConfidenceDraft(e.target.value)}
                disabled={confidenceSaving}
                style={ui.input}
              >
                {CONFIDENCE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
            </div>
            <div>
              <span style={ui.label}>Reason for override</span>
              <textarea
                value={confidenceReason}
                onChange={(e) => setConfidenceReason(e.target.value)}
                style={ui.textarea}
                placeholder="Why are you overriding this confidence?"
                disabled={confidenceSaving}
              />
            </div>
            {confidenceError ? <div style={{ color: '#fca5a5', fontSize: 13 }}>{confidenceError}</div> : null}
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              {confidenceCard.hasOverride ? (
                <button
                  type="button"
                  style={ui.btn}
                  onClick={() => clearConfidenceOverride().catch(() => {})}
                  disabled={confidenceSaving}
                >
                  Clear manual override
                </button>
              ) : <span />}
              <div style={{ display: 'flex', gap: 8 }}>
                <button type="button" style={ui.btn} onClick={() => setShowConfidenceModal(false)} disabled={confidenceSaving}>Cancel</button>
                <button type="button" style={ui.btnPrimary} onClick={() => submitConfidenceOverride(false).catch(() => {})} disabled={confidenceSaving}>
                  {confidenceSaving ? 'Saving…' : 'Save'}
                </button>
              </div>
            </div>
          </div>
        </ModalOverlay>
      ) : null}

      {showThreatClassModal ? (
        <ModalOverlay
          title="Edit threat classifications"
          size="md"
          initialFocusRef={threatClassSearchRef}
          onClose={() => {
            if (threatClassSaving) return;
            setShowThreatClassModal(false);
            setThreatClassDraft([]);
            setThreatClassError('');
          }}
          footer={(
            <>
              <button
                type="button"
                data-modal-cancel
                style={ui.btn}
                onClick={() => {
                  setShowThreatClassModal(false);
                  setThreatClassDraft([]);
                  setThreatClassError('');
                }}
                disabled={threatClassSaving}
              >
                Cancel
              </button>
              <button type="button" style={ui.btnPrimary} onClick={() => submitThreatClassification().catch(() => {})} disabled={threatClassSaving}>
                {threatClassSaving ? 'Saving…' : 'Save'}
              </button>
            </>
          )}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minHeight: 0 }}>
            <ThreatClassificationMultiSelect
              value={threatClassDraft}
              onChange={setThreatClassDraft}
              options={threatClassModalOptions}
              inactiveOptions={threatClassEditInactiveOptions}
              disabled={threatClassSaving}
              inline
              searchInputRef={threatClassSearchRef}
            />
            {threatClassError ? <div style={{ color: '#fca5a5', fontSize: 13 }}>{threatClassError}</div> : null}
          </div>
        </ModalOverlay>
      ) : null}

      {showThreatActorModal ? (
        <ModalOverlay
          title="Edit threat actors"
          size="md"
          initialFocusRef={threatActorSearchRef}
          onClose={() => {
            if (threatActorSaving) return;
            setShowThreatActorModal(false);
            setThreatActorDraft([]);
            setThreatActorError('');
          }}
          footer={(
            <>
              <button
                type="button"
                data-modal-cancel
                style={ui.btn}
                onClick={() => {
                  setShowThreatActorModal(false);
                  setThreatActorDraft([]);
                  setThreatActorError('');
                }}
                disabled={threatActorSaving}
              >
                Cancel
              </button>
              <button type="button" style={ui.btnPrimary} onClick={() => submitThreatActor().catch(() => {})} disabled={threatActorSaving}>
                {threatActorSaving ? 'Saving…' : 'Save'}
              </button>
            </>
          )}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minHeight: 0 }}>
            <ThreatActorMultiSelect
              value={threatActorDraft}
              onChange={setThreatActorDraft}
              options={threatActors}
              disabled={threatActorSaving}
              inline
              searchInputRef={threatActorSearchRef}
            />
            {threatActorError ? <div style={{ color: '#fca5a5', fontSize: 13 }}>{threatActorError}</div> : null}
            <div style={{ fontSize: 12, color: '#94a3b8', lineHeight: 1.45 }}>
              Edits analyst-managed associations only. Source-reported actors from feeds remain visible on Overview and are not removed by clearing this list.
            </div>
          </div>
        </ModalOverlay>
      ) : null}

      {showMalwareFamilyModal ? (
        <ModalOverlay
          title="Edit malware families"
          size="md"
          initialFocusRef={malwareFamilySearchRef}
          onClose={() => {
            if (malwareFamilySaving) return;
            setShowMalwareFamilyModal(false);
            setMalwareFamilyDraft([]);
            setMalwareFamilyError('');
          }}
          footer={(
            <>
              <button
                type="button"
                data-modal-cancel
                style={ui.btn}
                onClick={() => {
                  setShowMalwareFamilyModal(false);
                  setMalwareFamilyDraft([]);
                  setMalwareFamilyError('');
                }}
                disabled={malwareFamilySaving}
              >
                Cancel
              </button>
              <button type="button" style={ui.btnPrimary} onClick={() => submitMalwareFamilies().catch(() => {})} disabled={malwareFamilySaving}>
                {malwareFamilySaving ? 'Saving…' : 'Save'}
              </button>
            </>
          )}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minHeight: 0 }}>
            <MalwareFamilyMultiSelect
              value={malwareFamilyDraft}
              onChange={setMalwareFamilyDraft}
              selectedFamilies={getMalwareFamiliesFromSummary(summary)}
              disabled={malwareFamilySaving}
              inline
              searchInputRef={malwareFamilySearchRef}
            />
            {malwareFamilyError ? <div style={{ color: '#fca5a5', fontSize: 13 }}>{malwareFamilyError}</div> : null}
            <div style={{ fontSize: 12, color: '#94a3b8', lineHeight: 1.45 }}>
              Edits analyst-managed associations only. Create new families under Threat Intelligence → Malware Families.
              Source-reported families from AlienVault OTX pulses remain visible on Overview and are not removed by clearing this list.
            </div>
          </div>
        </ModalOverlay>
      ) : null}
      {catalogLinkTarget && summary ? (
        <SourceEntityCatalogLinkDialog
          key={`${catalogLinkTarget.kind}:${catalogLinkTarget.entity?.source_label_key || catalogLinkTarget.entity?.name}`}
          kind={catalogLinkTarget.kind}
          entity={catalogLinkTarget.entity}
          summary={summary}
          api={api}
          ModalOverlay={ModalOverlay}
          ui={ui}
          onClose={() => setCatalogLinkTarget(null)}
          onLinked={handleSourceEntityLinked}
          onRefresh={() => { load().catch(() => {}); }}
        />
      ) : null}
    </AppShell>
  );
}

function formatIocSourceDefaultExpiration(source) {
  const pol = source?.default_expire_policy || 'never';
  if (pol === 'never') return 'Never expires';
  if (pol === 'expire_after_days') {
    return `Expires after ${source?.default_expire_days || '?'} days`;
  }
  if (pol === 'custom_date') return 'Custom expire date';
  return formatExpirationPolicyLabel(pol);
}

function formatIocSourceDefaultsHelper(source, threatClassOptions) {
  if (!source) return null;
  const conf = confidenceLabel(source.default_confidence || 'medium');
  const threatSlug = source.default_threat_classification || 'unknown';
  const threatOption = threatClassOptions.find((o) => o.value === threatSlug);
  const threatLabel = threatOption?.label
    || String(threatSlug).replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
  return `Source defaults: Confidence ${conf} · Threat class ${threatLabel} · ${formatIocSourceDefaultExpiration(source)}`;
}

function IOCAddPage() {
  const { canWrite } = useSession();
  const { options: threatClassOptions } = useThreatClassifications();
  const [threatActors, setThreatActors] = useState([]);
  const [threatActorsLoading, setThreatActorsLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [message, setMessage] = useState(null);
  const [iocValue, setIocValue] = useState('');
  const [confidenceValue, setConfidenceValue] = useState('medium');
  const [sourceId, setSourceId] = useState('');
  const [sourceUrl, setSourceUrl] = useState('');
  const [primaryThreatClass, setPrimaryThreatClass] = useState([]);
  const [threatActorIds, setThreatActorIds] = useState([]);
  const [selectedTags, setSelectedTags] = useState([]);
  const [tagSuggestions, setTagSuggestions] = useState([]);
  const [tagSearch, setTagSearch] = useState('');
  const [tagsLoading, setTagsLoading] = useState(false);
  const [tagDropdownOpen, setTagDropdownOpen] = useState(false);
  const [note, setNote] = useState('');
  const [sources, setSources] = useState([]);
  const [sourcesLoading, setSourcesLoading] = useState(true);
  const iocFormRef = useRef(null);
  const tagDropdownRef = useRef(null);

  useEffect(() => {
    if (!message) return;
    const t = setTimeout(() => setMessage(null), 6000);
    return () => clearTimeout(t);
  }, [message]);

  async function loadSources() {
    setSourcesLoading(true);
    try {
      const { data } = await api.get('/ioc-sources');
      setSources(Array.isArray(data?.sources) ? data.sources : []);
    } catch {
      setSources([]);
    } finally {
      setSourcesLoading(false);
    }
  }

  useEffect(() => { loadSources().catch(() => {}); }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      setThreatActorsLoading(true);
      try {
        const { data } = await api.get('/threat-actors');
        if (active) setThreatActors(Array.isArray(data?.threat_actors) ? data.threat_actors : []);
      } catch {
        if (active) setThreatActors([]);
      } finally {
        if (active) setThreatActorsLoading(false);
      }
    })();
    return () => { active = false; };
  }, []);

  async function loadTagSuggestions(search = '') {
    setTagsLoading(true);
    try {
      const excludeIds = selectedTags.map((t) => Number(t.id)).filter((id) => Number.isFinite(id) && id > 0);
      const res = await api.get('/tags', {
        params: {
          active: true,
          limit: TAG_PICKER_LIMIT,
          q: String(search || '').trim() || undefined,
          exclude_ids: excludeIds.length ? excludeIds.join(',') : undefined
        }
      });
      setTagSuggestions(Array.isArray(res.data) ? res.data : []);
    } catch {
      setTagSuggestions([]);
    } finally {
      setTagsLoading(false);
    }
  }

  useEffect(() => {
    if (!tagDropdownOpen) {
      setTagSearch('');
      setTagSuggestions([]);
      return undefined;
    }
    const delayMs = String(tagSearch || '').trim() ? 250 : 0;
    const timer = setTimeout(() => {
      loadTagSuggestions(tagSearch).catch(() => {});
    }, delayMs);
    return () => clearTimeout(timer);
  }, [tagDropdownOpen, tagSearch, selectedTags]);

  useEffect(() => {
    if (!tagDropdownOpen) return undefined;
    const onDocMouseDown = (evt) => {
      if (!tagDropdownRef.current) return;
      if (!tagDropdownRef.current.contains(evt.target)) {
        setTagDropdownOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocMouseDown);
    return () => document.removeEventListener('mousedown', onDocMouseDown);
  }, [tagDropdownOpen]);

  function addSelectedTag(tag) {
    const id = Number(tag?.id);
    if (!Number.isFinite(id) || id <= 0) return;
    setSelectedTags((prev) => (
      prev.some((t) => Number(t.id) === id)
        ? prev
        : [...prev, { id, name: tag.name || String(id) }]
    ));
    setTagDropdownOpen(false);
    setTagSearch('');
  }

  function removeSelectedTag(tagId) {
    setSelectedTags((prev) => prev.filter((t) => Number(t.id) !== Number(tagId)));
  }

  function applySourceDefaults(nextSourceId) {
    const src = sources.find((s) => String(s.id) === String(nextSourceId));
    if (!src) return;
    if (src.default_confidence) setConfidenceValue(src.default_confidence);
    if (src.default_threat_classification && src.default_threat_classification !== 'unknown') {
      setPrimaryThreatClass([src.default_threat_classification]);
    } else setPrimaryThreatClass([]);
  }

  function handleSourceChange(e) {
    const next = e.target.value;
    setSourceId(next);
    applySourceDefaults(next);
  }

  function resetFormFields() {
    setIocValue('');
    setConfidenceValue('medium');
    setSourceId('');
    setSourceUrl('');
    setPrimaryThreatClass([]);
    setThreatActorIds([]);
    setSelectedTags([]);
    setTagDropdownOpen(false);
    setTagSearch('');
    setTagSuggestions([]);
    setNote('');
  }


  function detectIocType(value) {
    const v = String(value || '').trim();
    if (!v) return null;
    const ipv4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
    const ipv6 = /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|::1|::)$/;
    const url = /^(https?:\/\/)[^\s/$.?#].[^\s]*$/i;
    const hash = /^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$/;
    const domain = /^(?=.{1,253}$)(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$/;
    // UX hint only; the backend canonicalizes and validates (emailObservable.js).
    const email = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?=.{1,253}$)(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$/;

    if (url.test(v)) return 'url';
    if (ipv4.test(v) || ipv6.test(v)) return 'ip';
    if (hash.test(v)) return 'hash';
    if (email.test(v)) return 'email';
    if (domain.test(v)) return 'domain';
    return 'unknown';
  }

  function iocTypeStyle(type) {
    const map = {
      email: { color: '#fbbf24', border: '#d97706', bg: 'rgba(217,119,6,0.16)' },
      url: { color: '#60a5fa', border: '#2563eb', bg: 'rgba(37,99,235,0.15)' },
      domain: { color: '#22d3ee', border: '#0891b2', bg: 'rgba(8,145,178,0.18)' },
      ip: { color: '#34d399', border: '#059669', bg: 'rgba(5,150,105,0.18)' },
      hash: { color: '#f472b6', border: '#db2777', bg: 'rgba(219,39,119,0.16)' },
      unknown: { color: '#94a3b8', border: '#475569', bg: 'rgba(71,85,105,0.2)' }
    };
    return map[type] || map.unknown;
  }

  function confidencePillStyle(value) {
    if (value === 'high') return { color: '#fca5a5', bg: 'rgba(127,29,29,0.28)' };
    if (value === 'medium') return { color: '#fcd34d', bg: 'rgba(120,53,15,0.28)' };
    return { color: '#86efac', bg: 'rgba(22,101,52,0.25)' };
  }

  function relativeTime(dateVal) {
    const ts = new Date(dateVal || 0).getTime();
    if (!Number.isFinite(ts) || ts <= 0) return '-';
    const diffSec = Math.max(1, Math.floor((Date.now() - ts) / 1000));
    if (diffSec < 60) return `${diffSec}s ago`;
    const min = Math.floor(diffSec / 60);
    if (min < 60) return `${min} min ago`;
    const hr = Math.floor(min / 60);
    if (hr < 24) return `${hr}h ago`;
    const day = Math.floor(hr / 24);
    if (day < 7) return `${day}d ago`;
    return formatUserDateTime(dateVal);
  }

  const selectedSource = useMemo(
    () => sources.find((s) => String(s.id) === String(sourceId)) || null,
    [sources, sourceId]
  );
  const sourceDefaultsHelper = useMemo(
    () => formatIocSourceDefaultsHelper(selectedSource, threatClassOptions),
    [selectedSource, threatClassOptions]
  );

  async function onSubmit(e) {
    e.preventDefault();
    if (!canWrite || submitting) return;
    if (!sourceId) {
      setMessage({ type: 'error', text: 'Please select an IOC source.' });
      return;
    }
    setSubmitting(true);

    const selectedClasses = normalizeSelectedThreatClasses(primaryThreatClass);
    const payload = {
      ip: iocValue.trim(),
      source_id: Number(sourceId),
      source_url: sourceUrl.trim() || undefined,
      confidence: confidenceValue,
      threat_classifications: selectedClasses,
      threat_classification: selectedClasses[0] || 'unknown',
      primary_threat_classification: selectedClasses[0] || 'unknown',
      note: note.trim() || undefined
    };
    if (Array.isArray(threatActorIds) && threatActorIds.length) {
      payload.threat_actor_ids = threatActorIds;
    }
    if (selectedTags.length) {
      payload.tag_ids = selectedTags.map((t) => Number(t.id)).filter((id) => Number.isFinite(id) && id > 0);
    }

    try {
      const { data } = await api.post('/ioc/ip', payload);
      resetFormFields();
      if (data?.skipped) {
        setMessage({ type: 'duplicate', text: 'Already in list (duplicate).' });
      } else {
        const srcLabel = data?.source?.name || data?.source_name || 'source';
        const expLabel = data?.expiration_policy === 'never'
          ? 'never expires'
          : (data?.expires_at ? `expires ${formatUserDateTime(data.expires_at)}` : 'expiration set');
        setMessage({ type: 'success', text: `IOC saved · source: ${srcLabel}, ${expLabel}.` });
      }
    } catch (err) {
      const msg = apiErrorMessage(err, 'Failed to save record');
      setMessage({ type: 'error', text: msg });
    } finally {
      setSubmitting(false);
    }
  }

  const detectedType = detectIocType(iocValue);
  const detectedStyle = iocTypeStyle(detectedType || 'unknown');

  const messageStyle = message?.type === 'success'
    ? { background: 'rgba(34,197,94,0.16)', border: '1px solid #22c55e', color: '#86efac' }
    : message?.type === 'duplicate'
      ? { background: 'rgba(234,179,8,0.16)', border: '1px solid #eab308', color: '#fde68a' }
      : { background: 'rgba(239,68,68,0.16)', border: '1px solid #ef4444', color: '#fca5a5' };

  const confidenceStyle = confidencePillStyle(confidenceValue);
  const inputStyle = { width: '100%', minWidth: 0, height: 42, padding: '10px 12px', borderRadius: 10, border: '1px solid #334155', background: '#020617', color: '#e2e8f0', boxSizing: 'border-box' };
  const fieldLabelStyle = { display: 'block', marginBottom: 6, fontSize: 12, color: '#cbd5e1', fontWeight: 600 };
  const twoColRowStyle = { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 14, alignItems: 'end' };

  return (
    <AppShell>
      <section style={{ display: 'grid', gap: 14 }}>
        <div style={{ border: '1px solid #334155', borderRadius: 14, background: '#0f172a', padding: 18, boxShadow: '0 8px 28px rgba(2, 6, 23, 0.35)' }}>
          <h2 style={{ marginTop: 0, marginBottom: 14 }}>Add IOC</h2>
          {!canWrite && (
            <div style={{ marginBottom: 12, padding: 10, borderRadius: 8, border: '1px solid #475569', color: '#94a3b8', fontSize: 14 }}>
              Read-only role: adding IOCs is disabled.
            </div>
          )}
          {!sourcesLoading && !sources.length && canWrite ? (
            <div style={{ marginBottom: 12, padding: '12px 14px', borderRadius: 8, border: '1px solid #92400e', background: 'rgba(217,119,6,0.12)', color: '#fde68a', fontSize: 14 }}>
              No active IOC sources defined. Please create or enable a source first.
              {' '}
              <Link to="/administration/ioc-sources" style={{ color: '#93c5fd', fontWeight: 600 }}>Administration → IOC Sources</Link>
            </div>
          ) : null}
              {message && (
            <div role="alert" style={{ marginBottom: 12, padding: '10px 12px', borderRadius: 8, fontSize: 14, ...messageStyle }}>
              {message.text}
            </div>
              )}

          <form ref={iocFormRef} onSubmit={onSubmit} style={{ display: 'grid', gap: 14 }}>
            <div>
              <label htmlFor="ioc-value" style={{ ...fieldLabelStyle, letterSpacing: 0.3 }}>IOC Value</label>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <input id="ioc-value" name="ip" value={iocValue} onChange={(e) => setIocValue(e.target.value)} required disabled={!canWrite} spellCheck={false} style={{ ...inputStyle, flex: 1 }} />
                {detectedType && (
                  <span style={{ display: 'inline-flex', alignItems: 'center', whiteSpace: 'nowrap', padding: '6px 9px', borderRadius: 999, border: `1px solid ${detectedStyle.border}`, background: detectedStyle.bg, color: detectedStyle.color, fontWeight: 700, fontSize: 12, textTransform: 'uppercase', letterSpacing: 0.4 }}>
                    {detectedType}
                  </span>
                )}
              </div>
            </div>

            <div style={twoColRowStyle}>
              <div>
                <label htmlFor="source-id" style={fieldLabelStyle}>Source</label>
                <select
                  id="source-id"
                  required
                  value={sourceId}
                  onChange={handleSourceChange}
                  disabled={!canWrite || sourcesLoading || !sources.length}
                  style={inputStyle}
                >
                  <option value="">{sourcesLoading ? 'Loading sources…' : 'Select source…'}</option>
                  {sources.map((s) => (
                    <option key={s.id} value={s.id}>{s.name}</option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="source-url" style={fieldLabelStyle}>Source URL</label>
                <input id="source-url" value={sourceUrl} onChange={(e) => setSourceUrl(e.target.value)} disabled={!canWrite} style={inputStyle} placeholder="Optional" />
              </div>
            </div>

            {sourceDefaultsHelper ? (
              <p className="ioc-add-source-defaults" style={{ margin: 0, fontSize: 12, color: '#94a3b8', lineHeight: 1.45 }}>
                {sourceDefaultsHelper}
              </p>
            ) : null}

            <div style={twoColRowStyle}>
              <div>
                <label htmlFor="confidence" style={fieldLabelStyle}>Confidence</label>
                <select id="confidence" value={confidenceValue} onChange={(e) => setConfidenceValue(e.target.value)} disabled={!canWrite} style={{ ...inputStyle, background: confidenceStyle.bg, color: confidenceStyle.color, fontWeight: 700, fontSize: 12, textTransform: 'capitalize' }}>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                </select>
              </div>
            </div>
	            <div>
	              <label style={fieldLabelStyle}>Threat Classifications</label>
	              <ThreatClassificationMultiSelect
	                value={primaryThreatClass}
	                onChange={setPrimaryThreatClass}
	                options={threatClassOptions}
	                disabled={!canWrite}
	              />
	            </div>
	            <div>
	              <label style={fieldLabelStyle}>Threat Actors (optional)</label>
	              {threatActorsLoading ? (
	                <div style={{ color: '#94a3b8', fontSize: 13 }}>Loading threat actors…</div>
	              ) : (
	                <ThreatActorMultiSelect
	                  value={threatActorIds}
	                  onChange={setThreatActorIds}
	                  options={threatActors}
	                  disabled={!canWrite}
	                />
	              )}
	            </div>

            <div>
              <label style={fieldLabelStyle}>Tags (optional)</label>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                {selectedTags.map((tag) => (
                  <span
                    key={`add-tag-${tag.id}`}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 5,
                      padding: '3px 8px',
                      borderRadius: 999,
                      border: '1px solid #92400e',
                      fontSize: 12,
                      color: '#fbbf24',
                      background: 'rgba(146,64,14,0.12)'
                    }}
                  >
                    {tag.name}
                    <button
                      type="button"
                      onClick={() => removeSelectedTag(tag.id)}
                      title="Remove tag"
                      aria-label={`Remove ${tag.name}`}
                      disabled={!canWrite}
                      style={{ padding: 0, border: 'none', background: 'transparent', color: '#a16207', cursor: canWrite ? 'pointer' : 'not-allowed', lineHeight: 1, fontSize: 14 }}
                    >
                      ×
                    </button>
                  </span>
                ))}
                {!selectedTags.length ? (
                  <span style={{ color: '#64748b', fontSize: 12 }}>No tags selected</span>
                ) : null}
                <div style={{ position: 'relative' }} ref={tagDropdownRef}>
                  <button
                    type="button"
                    onClick={() => setTagDropdownOpen((v) => !v)}
                    disabled={!canWrite || submitting}
                    style={{
                      padding: '6px 10px',
                      borderRadius: 8,
                      border: '1px solid #334155',
                      background: '#111827',
                      color: '#93c5fd',
                      cursor: !canWrite || submitting ? 'not-allowed' : 'pointer',
                      fontSize: 12,
                      fontWeight: 600
                    }}
                  >
                    + Add Tag {tagsLoading ? '…' : ''}
                  </button>
                  {tagDropdownOpen ? (
                    <div style={{ position: 'absolute', top: 'calc(100% + 6px)', left: 0, width: 260, border: '1px solid #334155', borderRadius: 10, background: '#0b1220', zIndex: 30, padding: 8, overflow: 'hidden' }}>
                      <input
                        value={tagSearch}
                        onChange={(e) => setTagSearch(e.target.value)}
                        placeholder="Search tag..."
                        autoFocus
                        style={{ width: '100%', marginBottom: 8, padding: '8px 10px', borderRadius: 8, border: '1px solid #475569', background: '#020617', color: '#e2e8f0', boxSizing: 'border-box' }}
                      />
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, height: TAG_PICKER_LIST_HEIGHT, overflow: 'hidden' }}>
                        {tagsLoading ? (
                          <div style={{ color: '#94a3b8', fontSize: 12, padding: '4px 2px' }}>Loading…</div>
                        ) : tagSuggestions.map((t) => (
                          <button
                            key={`add-opt-tag-${t.id}`}
                            type="button"
                            onClick={() => addSelectedTag(t)}
                            style={{
                              textAlign: 'left',
                              border: '1px solid #334155',
                              borderRadius: 8,
                              padding: '6px 8px',
                              minHeight: TAG_PICKER_ITEM_HEIGHT,
                              boxSizing: 'border-box',
                              background: '#111827',
                              color: '#e5e7eb',
                              cursor: 'pointer',
                              flex: '0 0 auto'
                            }}
                          >
                            {t.name}
                          </button>
                        ))}
                        {!tagsLoading && !tagSuggestions.length && !String(tagSearch || '').trim() ? (
                          <div style={{ color: '#94a3b8', fontSize: 12, padding: '4px 2px' }}>No tags available</div>
                        ) : null}
                        {!tagsLoading && !tagSuggestions.length && String(tagSearch || '').trim() ? (
                          <div style={{ color: '#94a3b8', fontSize: 12, padding: '4px 2px' }}>No tag found</div>
                        ) : null}
                      </div>
                    </div>
                  ) : null}
                </div>
              </div>
            </div>

            <div>
              <label htmlFor="note" style={fieldLabelStyle}>Note</label>
              <input id="note" value={note} onChange={(e) => setNote(e.target.value)} disabled={!canWrite} style={inputStyle} />
            </div>

            <button type="submit" disabled={submitting || !canWrite || !sources.length} style={{ width: '100%', padding: '11px 14px', borderRadius: 10, border: '1px solid #1d4ed8', background: submitting || !canWrite || !sources.length ? '#1e3a8a' : '#2563eb', color: '#dbeafe', fontWeight: 700, letterSpacing: 0.3, cursor: submitting || !canWrite || !sources.length ? 'not-allowed' : 'pointer', opacity: submitting || !canWrite || !sources.length ? 0.7 : 1 }}>
              {submitting ? 'Adding...' : '+ Add IOC'}
            </button>
          </form>
        </div>
      </section>
    </AppShell>
  );
}

function ChangePasswordPage() {
  const navigate = useNavigate();
  const { authState, mustChangePassword } = useSession();

  useEffect(() => {
    if (authState === 'anon') {
      navigate('/login', { replace: true });
      return;
    }
    if (authState === 'authed' && !mustChangePassword) {
      navigate('/overview', { replace: true });
    }
  }, [authState, mustChangePassword, navigate]);

  if (authState === 'loading') {
    return <div style={{ padding: 24, fontFamily: 'sans-serif', color: '#94a3b8' }}>Loading…</div>;
  }

  return (
    <div className="login-shell">
      <main className="auth">
        <div className="top-brand">
          <img src={talonHoundLogo} alt="TalonHound" draggable={false} />
          <span className="wm">Talon<span className="hound">Hound</span></span>
        </div>

        <div className="card">
          <h1>Change password</h1>
          <p className="sub">You must set a new password before continuing.</p>

          <ChangePasswordForm variant="auth" onSuccess={() => navigate('/overview', { replace: true })} />
        </div>

        <p className="foot">TalonHound Console</p>
      </main>
    </div>
  );
}

function SetupGatePage() {
  const navigate = useNavigate();
  return (
    <InitialSetupPage
      onCompleted={(data) => {
        if (data?.system_timezone) setSystemTimezoneCache(data.system_timezone);
        notifyTimezoneChanged();
        navigate('/login', { replace: true });
      }}
    />
  );
}

function Protected({ children }) {
  const { authState, mustChangePassword } = useSession();
  const location = useLocation();

  if (authState === 'loading') {
    return <div style={{ padding: 24, fontFamily: 'sans-serif', color: '#94a3b8' }}>Loading…</div>;
  }
  if (authState === 'anon') return <Navigate to="/login" replace />;
  if (shouldForceChangePassword(mustChangePassword, location.pathname)) {
    return <Navigate to={CHANGE_PASSWORD_PATH} replace />;
  }
  return children;
}

function OverviewRoute() {
  const { userId } = useSession();
  return <AppShell><OverviewPage userId={userId} /></AppShell>;
}

function EvidenceRoute() {
  return <AppShell><DashboardEvidencePage /></AppShell>;
}

function DefaultRedirect() {
  const { authState, mustChangePassword } = useSession();

  if (authState === 'loading') {
    return <div style={{ padding: 24, fontFamily: 'sans-serif', color: '#94a3b8' }}>Loading…</div>;
  }
  if (authState === 'anon') return <Navigate to="/login" replace />;
  if (mustChangePassword) return <Navigate to={CHANGE_PASSWORD_PATH} replace />;
  return <Navigate to="/overview" replace />;
}

function App() {
  return (
    <>
      <style>{`
        :root {
          color-scheme: dark;
          --th-shell-pad: 16px;
          --th-shell-gap: 16px;
          --th-sidebar-width: 260px;
          --th-mobile-topbar-height: 52px;
          /* Top inset for position: sticky page content (the narrow layout's topbar). */
          --th-sticky-top: 0px;
        }
        html.modal-scroll-lock {
          overflow: hidden !important;
        }
        /* The viewport lock above is enough; hidden on <body> would also make it a
           scroll container and drop the sticky topbar back to the document top. */
        body.modal-scroll-lock {
          overflow: hidden !important;
          overflow: clip !important;
        }
        html.modal-scroll-lock .app-shell,
        body.modal-scroll-lock .app-shell {
          overflow: hidden;
        }
        html.modal-scroll-lock .main-content,
        body.modal-scroll-lock .main-content {
          overflow: hidden;
        }
        .app-shell {
          width: 100%;
          box-sizing: border-box;
          height: 100vh;
          height: 100dvh;
          overflow: hidden;
        }
        .main-content {
          flex: 1;
          min-width: 0;
          min-height: 0;
          overflow-y: auto;
        }
        .page-content {
          width: 100%;
          min-width: 0;
        }
        .modal-overlay {
          position: fixed;
          inset: 0;
          background: rgba(2, 6, 23, 0.72);
          z-index: 1000;
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 24px;
        }
        .modal-overlay--purge {
          z-index: 1100;
        }
        .modal-dialog {
          width: min(720px, 96vw);
          max-height: calc(100vh - 48px);
          display: flex;
          flex-direction: column;
          overflow: hidden;
          background: linear-gradient(180deg, #111827 0%, #0f172a 100%);
          border-radius: 12px;
          padding: 0;
          border: 1px solid #334155;
          color: #e2e8f0;
          box-shadow: 0 24px 60px rgba(2, 6, 23, 0.55);
        }
        .modal-dialog--sm {
          width: min(500px, 96vw);
        }
        .modal-dialog--md {
          width: min(720px, 96vw);
        }
        .modal-dialog--lg {
          width: min(960px, 96vw);
        }
        .modal-dialog--purge {
          width: min(560px, 100%);
        }
        .modal-dialog--legacy {
          padding: 24px;
          overflow-y: auto;
        }
        .modal-header {
          flex-shrink: 0;
          padding: 20px 24px 0;
        }
        .modal-title {
          margin: 0;
          color: #f1f5f9;
          font-size: 18px;
          font-weight: 700;
        }
        .modal-description {
          margin: 8px 0 0;
          color: #94a3b8;
          font-size: 13px;
          line-height: 1.5;
        }
        .modal-body {
          flex: 1 1 auto;
          min-height: 0;
          overflow-y: auto;
          padding: 16px 24px;
        }
        .modal-header + .modal-body {
          padding-top: 12px;
        }
        .modal-footer {
          flex-shrink: 0;
          display: flex;
          justify-content: flex-end;
          gap: 8px;
          flex-wrap: wrap;
          padding: 12px 24px 20px;
          border-top: 1px solid #334155;
          background: #0f172a;
        }
        .create-user-name-row {
          display: grid;
          grid-template-columns: 1fr 1fr;
          gap: 12px;
          margin-bottom: 12px;
        }
        @media (max-width: 640px) {
          .create-user-name-row {
            grid-template-columns: 1fr;
          }
          .modal-overlay {
            padding: 12px;
          }
          .modal-footer {
            flex-direction: column-reverse;
            align-items: stretch;
          }
          .modal-footer .th-btn {
            width: 100%;
            justify-content: center;
          }
        }
        .users-row-actions {
          display: flex;
          flex-wrap: wrap;
          gap: 8px;
          justify-content: flex-end;
          align-items: center;
          max-width: 100%;
        }
        @media (max-width: 640px) {
          .users-row-actions {
            justify-content: flex-start;
          }
        }
        /* Universal button shell — one look for all text buttons */
        button,
        .th-btn,
        a.th-btn {
          display: inline-flex;
          align-items: center;
          justify-content: center;
          gap: 6px;
          box-sizing: border-box;
          min-height: 36px;
          height: auto;
          padding: 8px 14px;
          border-radius: 8px;
          font: inherit;
          font-size: 13px;
          font-weight: 600;
          line-height: 1.2;
          border: 1px solid #475569;
          background: #1f2937;
          color: #e2e8f0;
          cursor: pointer;
          text-decoration: none;
          vertical-align: middle;
        }
        button:hover:not(:disabled),
        .th-btn:hover:not(:disabled),
        a.th-btn:hover {
          background: #273549;
          border-color: #64748b;
          color: #e2e8f0;
        }
        button:active:not(:disabled),
        .th-btn:active:not(:disabled),
        a.th-btn:active {
          background: #1a2332;
          border-color: #475569;
        }
        button:focus-visible,
        .th-btn:focus-visible,
        a.th-btn:focus-visible {
          outline: 2px solid rgba(147, 197, 253, 0.7);
          outline-offset: 2px;
        }
        button:disabled,
        .th-btn:disabled,
        .th-btn.is-loading,
        a.th-btn[aria-disabled='true'] {
          opacity: 0.5;
          cursor: not-allowed;
          pointer-events: none;
        }
        /* Semantic variants kept for markup compatibility — visually identical */
        .th-btn--primary,
        .th-btn--secondary,
        .th-btn--ghost,
        .th-btn--danger,
        .th-btn--danger-solid,
        .th-btn--warning,
        .th-btn--success,
        .th-btn--md {
          background: #1f2937;
          border-color: #475569;
          color: #e2e8f0;
        }
        .th-btn--primary:hover:not(:disabled),
        .th-btn--secondary:hover:not(:disabled),
        .th-btn--ghost:hover:not(:disabled),
        .th-btn--danger:hover:not(:disabled),
        .th-btn--danger-solid:hover:not(:disabled),
        .th-btn--warning:hover:not(:disabled),
        .th-btn--success:hover:not(:disabled) {
          background: #273549;
          border-color: #64748b;
          color: #e2e8f0;
        }
        /* Compact — table / dense row actions only */
        .th-btn--compact,
        .th-btn--sm {
          min-height: 30px;
          padding: 5px 10px;
          font-size: 12px;
        }
        .th-btn--icon {
          padding: 0;
          width: 32px;
          height: 32px;
          min-height: 32px;
          min-width: 32px;
        }
        html, body, #root {
          background: #0b1220 !important;
          color: #e2e8f0 !important;
        }
        body {
          margin: 0;
        }
        * { scrollbar-color: #334155 #0b1220; }
        aside, section, main, table, thead, tbody, tr, th, td, div {
          border-color: #334155 !important;
        }
        section, aside, table, .card, [style*='background: #fff'], [style*='background: #ffffff'], [style*='background: #f8fafc'] {
          background: #111827 !important;
          color: #e2e8f0 !important;
        }
        input, select, textarea {
          background: #0f172a !important;
          color: #e2e8f0 !important;
          border: 1px solid #334155 !important;
        }
        a { color: #93c5fd !important; }
        thead tr { background: #1f2937 !important; }
        tbody tr { background: #111827 !important; }
        code { color: #93c5fd !important; }
        table th, table td { border-right: 1px solid #334155 !important; }
        table th:last-child, table td:last-child { border-right: none !important; }
        .ioc-table th, .ioc-table td { border-right: 1px solid #334155 !important; }
        .ioc-table th:last-child, .ioc-table td:last-child { border-right: none !important; }
        .ioc-list-page .ioc-list-table {
          background: #0f172a !important;
        }
        .ioc-list-page .ioc-list-table thead tr {
          background: #1f2937 !important;
        }
        .ioc-list-page .ioc-list-table th {
          color: #94a3b8;
        }
        .ioc-list-page .ioc-list-table td {
          color: #e2e8f0;
        }
        .ioc-list-page .ioc-list-table tbody tr {
          border-bottom: 1px solid #334155 !important;
        }
        @media (max-width: 980px) {
          .ioc-list-page .ioc-list-col-secondary { display: none; }
          .ioc-list-page .ioc-list-table { min-width: 720px !important; }
        }
        @media (max-width: 720px) {
          .ioc-list-page .ioc-list-col-secondary,
          .ioc-list-page .ioc-list-col-tertiary { display: none; }
          .ioc-list-page .ioc-list-table { min-width: 0 !important; }
        }
        .ioc-list-source-badge {
          display: inline;
          padding: 2px 8px;
          border-radius: 6px;
          background: rgba(148, 163, 184, 0.12);
          border: 1px solid rgba(148, 163, 184, 0.25);
          color: #e2e8f0;
          line-height: 1.35;
          word-break: break-word;
          overflow-wrap: anywhere;
        }
        .ioc-list-source-muted {
          display: inline;
          color: #94a3b8;
          font-style: italic;
          line-height: 1.35;
        }
        .ioc-list-page button.ioc-list-source-link {
          display: inline;
          max-width: 100%;
          background: rgba(148, 163, 184, 0.12);
          border: 1px solid rgba(148, 163, 184, 0.25);
          color: #e2e8f0;
          border-radius: 6px;
          padding: 2px 8px;
          font: inherit;
          text-align: left;
          cursor: pointer;
          text-decoration: none;
          line-height: 1.35;
          word-break: break-word;
          overflow-wrap: anywhere;
        }
        .ioc-list-page button.ioc-list-source-link:hover {
          filter: brightness(1.12);
        }
        .ioc-list-page button.ioc-list-source-link:focus-visible {
          outline: 2px solid #93c5fd;
          outline-offset: 2px;
        }
        .ioc-list-page button.ioc-list-source-link .ioc-list-source-extra {
          color: currentColor;
          opacity: 0.75;
          font-weight: 600;
        }
        .integrations-feeds-table-scroll {
          overflow-x: auto;
          max-width: 100%;
          -webkit-overflow-scrolling: touch;
        }
        .integrations-feeds-table {
          width: 100%;
          min-width: 760px;
          table-layout: auto;
        }
        .integrations-feeds-table .integrations-feeds-col-state { min-width: 88px; width: 88px; }
        .integrations-feeds-table .integrations-feeds-col-feed { min-width: 180px; }
        .integrations-feeds-table .integrations-feeds-col-health { min-width: 100px; width: 100px; }
        .integrations-feeds-table .integrations-feeds-col-last-run { min-width: 130px; }
        .integrations-feeds-table .integrations-feeds-col-metrics { min-width: 220px; }
        .integrations-feeds-table .integrations-feeds-col-next-run { min-width: 130px; }
        .integrations-feeds-table .integrations-feeds-col-action { min-width: 110px; width: 110px; }
        .integrations-feeds-table .integrations-feeds-feed-name {
          word-break: normal;
          overflow-wrap: normal;
          white-space: normal;
        }
        .integrations-feeds-table .integrations-feeds-action-cell {
          white-space: nowrap;
          vertical-align: top;
        }
        .integrations-feeds-table .integrations-feeds-action-buttons {
          min-width: 96px;
        }
        .integrations-feeds-table .integrations-feeds-action-buttons button {
          white-space: nowrap;
        }
        .threat-classifications-table {
          width: 100%;
          table-layout: fixed;
          font-size: 13px;
        }
        .threat-classifications-table .tc-col-handle { width: 44px; text-align: center; }
        .threat-classifications-table .tc-col-classification { width: 24%; min-width: 160px; }
        .threat-classifications-table .tc-col-description { width: auto; }
        .threat-classifications-table .tc-col-mitre { width: 120px; min-width: 100px; }
        .threat-classifications-table .tc-col-status { width: 88px; }
        .threat-classifications-table .tc-col-builtin { width: 72px; text-align: center; }
        .threat-classifications-table .tc-col-actions { width: 160px; }
        .threat-classifications-table .tc-description-cell {
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
          max-width: 0;
        }
        .threat-classifications-table .tc-actions-cell {
          white-space: nowrap;
          vertical-align: middle;
        }
        .threat-classifications-table .tc-action-buttons {
          display: inline-flex;
          flex-wrap: nowrap;
          gap: 6px;
          align-items: center;
        }
        .threat-classifications-table .tc-action-buttons button {
          white-space: nowrap;
        }
        .threat-classifications-table .tc-drag-handle:active {
          cursor: grabbing;
        }
        .threat-actors-page .threat-actors-table-wrap {
          margin-top: 16px;
          overflow-x: auto;
        }
        .threat-actors-page .threat-actors-table {
          width: 100%;
          table-layout: fixed;
          font-size: 13px;
        }
        .threat-actors-page .threat-actors-table .ta-col-name { width: 16%; min-width: 140px; }
        .threat-actors-page .threat-actors-table .ta-col-aliases { width: 20%; min-width: 160px; }
        .threat-actors-page .threat-actors-table .ta-col-description { width: auto; }
        .threat-actors-page .threat-actors-table .ta-col-iocs { width: 76px; text-align: right; }
        .ta-discovery-page .ta-discovery-table { min-width: 640px; }
        .ta-discovery-page .ta-discovery-table tbody tr:hover { background: rgba(30,41,59,0.45); }
        @media (max-width: 760px) {
          .ta-discovery-page .ta-discovery-col-secondary { display: none; }
          .ta-discovery-page .ta-discovery-table { min-width: 0; }
        }
        .threat-actors-page .threat-actors-table .ta-col-active { width: 72px; }
        .threat-actors-page .threat-actors-table .ta-col-created { width: 160px; }
        /* Three compact actions (View IOCs + Edit + Disable): match Malware Families width. */
        .threat-actors-page .threat-actors-table .ta-col-actions { width: ${THREAT_ACTOR_ACTIONS_COL_WIDTH_PX}px; }
        .threat-actors-page .threat-actors-table tbody tr {
          border-bottom: 1px solid #334155;
        }
        .threat-actors-page .threat-actors-table tbody tr:hover {
          background: rgba(30, 41, 59, 0.55);
        }
        .threat-actors-page .threat-actors-table td {
          vertical-align: middle;
        }
        .threat-actors-page .ta-clamp-description,
        .threat-actors-page .ta-clamp-aliases {
          display: -webkit-box;
          -webkit-box-orient: vertical;
          overflow: hidden;
          text-overflow: ellipsis;
          word-break: break-word;
          overflow-wrap: anywhere;
          white-space: normal;
        }
        .threat-actors-page .ta-clamp-description {
          -webkit-line-clamp: 3;
          line-clamp: 3;
        }
        .threat-actors-page .ta-clamp-aliases {
          -webkit-line-clamp: 2;
          line-clamp: 2;
        }
        .threat-actors-page .ta-description-button {
          display: block;
          width: 100%;
          padding: 0;
          margin: 0;
          border: 0;
          background: transparent;
          color: inherit;
          font: inherit;
          text-align: left;
          cursor: pointer;
        }
        .threat-actors-page .ta-description-button:hover {
          color: #cbd5e1;
        }
        .threat-actors-page .ta-description-button:focus-visible {
          outline: 2px solid #93c5fd;
          outline-offset: 2px;
          border-radius: 4px;
        }
        .threat-actors-page .ta-description-static,
        .threat-actors-page .ta-aliases-static {
          display: block;
        }
        .threat-actors-page .ta-col-actions {
          vertical-align: middle;
        }
        .threat-actors-page .ta-action-buttons {
          display: flex;
          flex-wrap: wrap;
          gap: 6px;
          align-items: center;
          width: 100%;
          max-width: 100%;
          min-width: 0;
          box-sizing: border-box;
        }
        .threat-actors-page .ta-action-buttons button,
        .threat-actors-page .ta-action-buttons a {
          white-space: nowrap;
          flex: 0 0 auto;
          max-width: 100%;
          box-sizing: border-box;
        }
        @media (max-width: 980px) {
          .threat-actors-page .threat-actors-table .ta-col-created { display: none; }
          .threat-actors-page .threat-actors-table { min-width: 940px; }
        }
        .malware-families-page .malware-families-table-wrap {
          margin-top: 16px;
          overflow-x: auto;
        }
        .malware-families-page .malware-families-table {
          width: 100%;
          table-layout: fixed;
          font-size: 13px;
        }
        .malware-families-page .malware-families-table .mf-col-name { width: 16%; min-width: 140px; }
        .malware-families-page .malware-families-table .mf-col-aliases { width: 20%; min-width: 160px; }
        .malware-families-page .malware-families-table .mf-col-description { width: auto; }
        .malware-families-page .malware-families-table .mf-col-iocs { width: 76px; text-align: right; }
        .mf-discovery-page .mf-discovery-table { min-width: 640px; }
        .mf-discovery-page .mf-discovery-table tbody tr:hover { background: rgba(30,41,59,0.45); }
        @media (max-width: 760px) {
          .mf-discovery-page .mf-discovery-col-secondary { display: none; }
          .mf-discovery-page .mf-discovery-table { min-width: 0; }
        }
        .malware-families-page .malware-families-table .mf-col-active { width: 72px; }
        .malware-families-page .malware-families-table .mf-col-created { width: 160px; }
        /* Three compact actions (View IOCs + Edit + Disable): ~208px content + cell padding. */
        .malware-families-page .malware-families-table .mf-col-actions { width: ${MALWARE_FAMILY_ACTIONS_COL_WIDTH_PX}px; }
        .malware-families-page .malware-families-table tbody tr {
          border-bottom: 1px solid #334155;
        }
        .malware-families-page .malware-families-table tbody tr:hover {
          background: rgba(30, 41, 59, 0.55);
        }
        .malware-families-page .malware-families-table td {
          vertical-align: middle;
        }
        .malware-families-page .mf-clamp-description,
        .malware-families-page .mf-clamp-aliases {
          display: -webkit-box;
          -webkit-box-orient: vertical;
          overflow: hidden;
          text-overflow: ellipsis;
          word-break: break-word;
          overflow-wrap: anywhere;
          white-space: normal;
        }
        .malware-families-page .mf-clamp-description {
          -webkit-line-clamp: 3;
          line-clamp: 3;
        }
        .malware-families-page .mf-clamp-aliases {
          -webkit-line-clamp: 2;
          line-clamp: 2;
        }
        .malware-families-page .mf-description-button {
          display: block;
          width: 100%;
          padding: 0;
          margin: 0;
          border: 0;
          background: transparent;
          color: inherit;
          font: inherit;
          text-align: left;
          cursor: pointer;
        }
        .malware-families-page .mf-description-button:hover {
          color: #cbd5e1;
        }
        .malware-families-page .mf-description-button:focus-visible {
          outline: 2px solid #93c5fd;
          outline-offset: 2px;
          border-radius: 4px;
        }
        .malware-families-page .mf-description-static,
        .malware-families-page .mf-aliases-static {
          display: block;
        }
        .malware-families-page .mf-col-actions {
          vertical-align: middle;
        }
        /*
         * Constrain the flex box to the Actions cell width. Without width/min-width:0,
         * table-layout:fixed still lets the flex min-content (all three buttons) paint
         * past the cell/table edge even when flex-wrap is set.
         */
        .malware-families-page .mf-action-buttons {
          display: flex;
          flex-wrap: wrap;
          gap: 6px;
          align-items: center;
          width: 100%;
          max-width: 100%;
          min-width: 0;
          box-sizing: border-box;
        }
        .malware-families-page .mf-action-buttons button,
        .malware-families-page .mf-action-buttons a {
          white-space: nowrap;
          flex: 0 0 auto;
          max-width: 100%;
          box-sizing: border-box;
        }
        @media (max-width: 980px) {
          .malware-families-page .malware-families-table .mf-col-created { display: none; }
          .malware-families-page .malware-families-table { min-width: 940px; }
        }
        .app-feedback-stack {
          position: fixed;
          top: var(--th-shell-pad);
          left: 0;
          right: 0;
          /* Below modal overlays (1000+) and confirms (1200); above page chrome. */
          z-index: 900;
          display: flex;
          flex-direction: column;
          align-items: center;
          gap: 8px;
          box-sizing: border-box;
          width: auto;
          max-width: none;
          padding-left: max(12px, env(safe-area-inset-left, 0px));
          padding-right: max(12px, env(safe-area-inset-right, 0px));
          pointer-events: none;
        }
        @media (min-width: 1024px) {
          /* Center over main content, not the full viewport (sidebar is in-flow). */
          body:has(.app-shell > .sidebar) .app-feedback-stack {
            padding-left: calc(var(--th-shell-pad) + var(--th-sidebar-width) + var(--th-shell-gap));
            padding-right: var(--th-shell-pad);
          }
        }
        .app-feedback {
          pointer-events: auto;
          box-sizing: border-box;
          display: flex;
          align-items: flex-start;
          gap: 8px;
          width: min(360px, 100%);
          max-width: 100%;
          padding: 10px 12px;
          border-radius: 10px;
          border: 1px solid #334155;
          background: #0f172a;
          color: #e2e8f0;
          box-shadow: 0 12px 40px rgba(2, 6, 23, 0.45);
          font-size: 13px;
          line-height: 1.45;
        }
        .app-feedback-text {
          flex: 1;
          min-width: 0;
          overflow-wrap: anywhere;
          word-break: break-word;
        }
        .app-feedback--success {
          border-color: #166534;
          background: rgba(22, 101, 52, 0.22);
          color: #86efac;
        }
        .app-feedback--error {
          border-color: #7f1d1d;
          background: rgba(127, 29, 29, 0.28);
          color: #fca5a5;
        }
        .app-feedback--warning {
          border-color: #854d0e;
          background: rgba(120, 53, 15, 0.28);
          color: #fcd34d;
        }
        .app-feedback--info {
          border-color: #1d4ed8;
          background: rgba(37, 99, 235, 0.18);
          color: #bfdbfe;
        }
        .app-feedback-dismiss {
          padding: 0 6px !important;
          min-width: 28px;
          height: 28px;
          font-size: 18px;
          line-height: 1;
        }
        .app-empty-state {
          padding: 28px 16px;
          text-align: center;
          color: #94a3b8;
        }
        .app-empty-title {
          color: #e2e8f0;
          font-size: 15px;
          font-weight: 600;
          margin-bottom: 6px;
        }
        .app-empty-desc {
          font-size: 13px;
          line-height: 1.5;
          margin-bottom: 14px;
          max-width: 420px;
          margin-left: auto;
          margin-right: auto;
        }
        .sr-only {
          position: absolute;
          width: 1px;
          height: 1px;
          padding: 0;
          margin: -1px;
          overflow: hidden;
          clip: rect(0, 0, 0, 0);
          white-space: nowrap;
          border: 0;
        }
        @media (max-width: 720px) {
          .threat-classifications-table .tc-col-builtin { display: none; }
          .threat-classifications-table .tc-col-mitre { display: none; }
          .threat-classifications-table .tc-col-description { display: none; }
          .threat-classifications-table .tc-col-handle { width: 40px; }
          .threat-classifications-table .tc-col-actions { width: 120px; }
          .threat-classifications-table .tc-action-buttons {
            flex-direction: column;
            align-items: stretch;
            gap: 4px;
          }
          .threat-classifications-table .tc-action-buttons button {
            width: 100%;
          }
        }
        .published-feeds-page input:focus,
        .published-feeds-page select:focus,
        .published-feeds-page textarea:focus {
          outline: none !important;
          border-color: #3b82f6 !important;
          box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.35) !important;
        }
        .published-feeds-page input::placeholder,
        .published-feeds-page textarea::placeholder {
          color: #64748b !important;
          opacity: 1;
        }
        .published-feeds-page .published-feeds-table thead tr {
          background: #0f172a !important;
        }
        .queue-health-panel {
          background: #0f172a !important;
          color: #e2e8f0 !important;
          border: 1px solid #334155 !important;
        }
        .queue-health-panel--healthy {
          background: rgba(22, 101, 52, 0.22) !important;
          border-color: #166534 !important;
        }
        .queue-health-panel--degraded {
          background: rgba(120, 53, 15, 0.28) !important;
          border-color: #854d0e !important;
        }
        .queue-health-panel--blocked {
          background: rgba(127, 29, 29, 0.32) !important;
          border-color: #991b1b !important;
        }
        .queue-health-warnings {
          margin: 8px 0 0;
          padding-left: 18px;
          color: #fcd34d !important;
        }
        .queue-recover-preview {
          background: rgba(120, 53, 15, 0.28) !important;
          color: #e2e8f0 !important;
          border: 1px solid #854d0e !important;
        }
        .queue-recover-error {
          color: #fca5a5 !important;
        }

        /* --- Responsive layout ------------------------------- */

        .mobile-topbar {
          display: none;
          align-items: center;
          gap: 12px;
          padding: 0 14px;
          height: var(--th-mobile-topbar-height);
          border-bottom: 1px solid #334155;
          position: sticky;
          top: 0;
          z-index: 100;
          box-sizing: border-box;
          flex-shrink: 0;
          background: #111827 !important;
          width: 100%;
        }
        button.mobile-menu-btn {
          background: transparent !important;
          border: none !important;
          box-shadow: none !important;
          color: #e2e8f0 !important;
          padding: 4px 8px !important;
          cursor: pointer;
          line-height: 1;
          flex-shrink: 0;
        }
        button.mobile-menu-btn .sidebar-nav-icon,
        button.mobile-menu-btn .sidebar-nav-icon svg {
          width: 22px;
          height: 22px;
          flex-basis: 22px;
        }
        .mobile-topbar-title {
          flex: 1;
          font-weight: 700;
          font-size: 16px;
          color: #f1f5f9 !important;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .mobile-topbar-user {
          font-size: 12px;
          color: #94a3b8 !important;
          white-space: nowrap;
          max-width: 120px;
          overflow: hidden;
          text-overflow: ellipsis;
          flex-shrink: 0;
        }
        .mobile-backdrop {
          position: fixed;
          inset: 0;
          background: rgba(2, 6, 23, 0.6) !important;
          z-index: 198;
          border: none !important;
        }
        .mobile-sidebar-close {
          display: none;
          padding: 8px 4px 4px;
          text-align: right;
        }
        .mobile-sidebar-close button {
          background: transparent !important;
          border: none !important;
          color: #94a3b8 !important;
          padding: 4px 8px !important;
          cursor: pointer;
          line-height: 1;
        }

        @media (max-width: 1023px) {
          :root {
            --th-sticky-top: var(--th-mobile-topbar-height);
          }
          /* The document scrolls in this layout. clip, not hidden: overflow-x: hidden
             turns <body> into a scroll container that never scrolls, which silently
             disables every position: sticky below it (topbar, toolbars). */
          html, body {
            overflow-x: hidden;
            overflow-x: clip;
          }
          html {
            scroll-padding-top: var(--th-sticky-top);
          }
          .app-shell {
            flex-direction: column !important;
            padding: 0 !important;
            margin: 0 !important;
            gap: 0 !important;
            align-items: stretch !important;
            height: auto !important;
            overflow: visible !important;
          }
          .sidebar-nav {
            flex: 0 0 auto !important;
            min-height: 0 !important;
            overflow: visible !important;
          }
          .mobile-topbar {
            display: flex !important;
          }
          .sidebar {
            position: fixed !important;
            left: 0 !important;
            top: 0 !important;
            height: 100vh !important;
            width: min(85vw, 300px) !important;
            overflow-y: auto !important;
            border-radius: 0 !important;
            border-top: none !important;
            border-bottom: none !important;
            border-left: none !important;
            transform: translateX(-100%);
            transition: transform 0.25s ease;
            z-index: 200 !important;
            box-sizing: border-box !important;
            flex: none !important;
          }
          .sidebar--open {
            transform: translateX(0) !important;
          }
          .mobile-sidebar-close {
            display: block;
          }
          .main-content {
            width: 100% !important;
            max-width: 100% !important;
            min-width: 0 !important;
            box-sizing: border-box !important;
            padding: 16px 14px !important;
            overflow: visible !important;
          }
          .app-feedback-stack {
            top: calc(var(--th-mobile-topbar-height) + 8px);
          }
        }

        @media (max-width: 767px) {
          .main-content {
            padding: 12px 10px !important;
          }
          .modal-footer {
            flex-direction: column-reverse;
          }
          .modal-footer button {
            width: 100%;
          }
        }
      `}</style>
      <BrowserRouter>
        <SessionProvider>
        <AppFeedbackProvider>
        <AppConfirmProvider>
        <ReasonPromptProvider>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/change-password" element={<ChangePasswordPage />} />
          <Route path="/setup" element={<SetupGatePage />} />
          <Route path="/system" element={<Navigate to="/ioc" replace />} />
          <Route path="/overview" element={<Protected><OverviewRoute /></Protected>} />
          <Route path="/overview/evidence" element={<Protected><EvidenceRoute /></Protected>} />
          <Route path="/ioc" element={<Protected><IOCListPage /></Protected>} />
          <Route path="/watchlist" element={<Protected><WatchlistPage /></Protected>} />
          <Route path="/ioc/details/:publicId" element={<Protected><IOCDetailsPage /></Protected>} />
          <Route path="/ioc/details/:type/:observable" element={<Protected><LegacyIOCDetailsRedirect /></Protected>} />
          <Route path="/ioc/new" element={<Protected><IOCAddPage /></Protected>} />
          <Route path="/operations/ioc-suppressions" element={<Protected><IOCSuppressionsPage /></Protected>} />
          <Route path="/action-center" element={<Protected><ActionCenterPage /></Protected>} />
          <Route path="/threat-intelligence" element={<Navigate to="/threat-intelligence/feeds" replace />} />
          <Route path="/threat-intelligence/threat-library" element={<Protected><ThreatLibraryPage /></Protected>} />
          <Route path="/threat-intelligence/threat-library/ai-settings" element={<Protected><ThreatLibraryAiSettingsPage /></Protected>} />
          <Route path="/threat-intelligence/threat-library/:reportId" element={<Protected><ThreatLibraryReportPage /></Protected>} />
          <Route path="/threat-intelligence/feeds" element={<Protected><IntegrationsPage /></Protected>} />
          <Route path="/threat-intelligence/enrichment" element={<Navigate to="/administration/enrichment-providers" replace />} />
          <Route path="/threat-intelligence/queue" element={<Protected><IntegrationsQueueStatusPage /></Protected>} />
          <Route path="/threat-intelligence/custom-threat-feeds" element={<Protected><CustomThreatFeedsPage /></Protected>} />
          <Route path="/threat-intelligence/published-feeds" element={<Protected><PublishedFeedsPage /></Protected>} />
          <Route path="/administration/audit-logs" element={<Protected><AuditLogsPage /></Protected>} />
          <Route path="/administration/tags" element={<Protected><TagManagerPage /></Protected>} />
          <Route path="/administration/threat-classifications" element={<Protected><ThreatClassificationManagerPage /></Protected>} />
          <Route path="/administration/threat-actors" element={<Protected><ThreatActorManagerPage /></Protected>} />
          <Route path="/threat-intelligence/threat-actors/:actorId" element={<Protected><ThreatActorIocsPage /></Protected>} />
          <Route path="/administration/malware-families" element={<Protected><MalwareFamilyManagerPage /></Protected>} />
          <Route path="/threat-intelligence/malware-families/source-label" element={<Protected><MalwareFamilyIocsPage mode="label" /></Protected>} />
          <Route path="/threat-intelligence/malware-families/:familyId" element={<Protected><MalwareFamilyIocsPage mode="family" /></Protected>} />
          <Route path="/administration/ioc-sources" element={<Protected><IocSourcesPage /></Protected>} />
          <Route path="/administration/api-keys" element={<Protected><ApiKeysPage /></Protected>} />
          <Route path="/administration/enrichment-providers" element={<Protected><EnrichmentProvidersPage /></Protected>} />
          <Route path="/administration/enrichment-usage" element={<Protected><EnrichmentUsagePage /></Protected>} />
          <Route path="/system/health" element={<Protected><SystemHealthPage /></Protected>} />
          <Route path="/administration/backup-restore" element={<Protected><BackupRestorePage /></Protected>} />
          <Route path="/administration/users" element={<Protected><UsersPage /></Protected>} />
          <Route path="/administration" element={<Protected><AdministrationSettingsPage /></Protected>} />
          <Route path="/settings" element={<Navigate to="/administration" replace />} />
          <Route path="*" element={<DefaultRedirect />} />
        </Routes>
        </ReasonPromptProvider>
        </AppConfirmProvider>
        </AppFeedbackProvider>
        </SessionProvider>
      </BrowserRouter>
    </>
  );
}

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
