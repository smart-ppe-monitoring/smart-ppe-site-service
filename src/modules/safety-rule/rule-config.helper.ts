import {
  DEFAULT_MODEL_CAPABILITIES,
  EffectiveRuleConfigItem,
  ModelCapabilityManifest,
  RULE_CONFIG_SOURCE,
  RuleConfigItem,
  RuleConfigSource,
  RuleScheduleItem,
  SafetyRuleCatalogItem,
} from "../../common/constants/rule-catalog.constant";

export interface LegacyFlatSafetyFields {
  confidenceThreshold?: number | null;
  helmetConfirmationDuration?: number | null;
  confirmationDuration?: number | null;
  vestConfirmationDuration?: number | null;
  restrictedAreaConfirmationDuration?: number | null;
  cooldownDuration?: number | null;
  enableNoHelmet?: boolean | null;
  enableNoVest?: boolean | null;
  enableRestrictedArea?: boolean | null;
}

export function normalizeStoredRuleConfigs(raw: unknown): RuleConfigItem[] {
  if (!Array.isArray(raw)) return [];
  const items: RuleConfigItem[] = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== "object") continue;
    const obj = entry as Record<string, unknown>;
    if (typeof obj.code !== "string" || !obj.code.trim()) continue;
    items.push({
      code: obj.code.trim().toUpperCase(),
      ...(obj.enabled !== undefined ? { enabled: obj.enabled as boolean | null } : {}),
      ...(obj.confirmationSeconds !== undefined
        ? { confirmationSeconds: obj.confirmationSeconds as number | null }
        : {}),
      ...(obj.cooldownSeconds !== undefined
        ? { cooldownSeconds: obj.cooldownSeconds as number | null }
        : {}),
      ...(obj.minConfidence !== undefined
        ? { minConfidence: obj.minConfidence as number | null }
        : {}),
      ...(obj.severityOverride !== undefined
        ? {
            severityOverride:
              obj.severityOverride as RuleConfigItem["severityOverride"],
          }
        : {}),
      ...(obj.schedules !== undefined
        ? {
            schedules: Array.isArray(obj.schedules)
              ? (obj.schedules as RuleScheduleItem[])
              : null,
          }
        : {}),
      ...(obj.extraParams !== undefined
        ? {
            extraParams:
              obj.extraParams && typeof obj.extraParams === "object"
                ? (obj.extraParams as Record<string, unknown>)
                : null,
          }
        : {}),
    });
  }
  return items;
}

/**
 * Đồng bộ hai chiều giữa `ruleConfigs[]` và các cột phẳng cũ của 3 quy tắc lõi
 * (NO_HELMET, NO_VEST, RESTRICTED_AREA) để tương thích ngược với AI Service (Phase 3).
 */
export function mergeAndSyncRuleConfigs(
  existingRuleConfigs: unknown,
  incomingRuleConfigs: RuleConfigItem[] | undefined,
  legacyFields: LegacyFlatSafetyFields,
  isPartialOverride: boolean,
): {
  ruleConfigs: RuleConfigItem[];
  flat: Required<Omit<LegacyFlatSafetyFields, "confirmationDuration">> | LegacyFlatSafetyFields;
} {
  const byCode = new Map<string, RuleConfigItem>();
  for (const item of normalizeStoredRuleConfigs(existingRuleConfigs)) {
    byCode.set(item.code, { ...item });
  }

  const touch = (code: string): RuleConfigItem => {
    const existing = byCode.get(code) ?? { code };
    byCode.set(code, existing);
    return existing;
  };

  // 1. Apply incoming ruleConfigs[] first
  if (Array.isArray(incomingRuleConfigs)) {
    for (const incoming of incomingRuleConfigs) {
      const code = incoming.code.trim().toUpperCase();
      const target = touch(code);
      if (incoming.enabled !== undefined) target.enabled = incoming.enabled;
      if (incoming.confirmationSeconds !== undefined) {
        target.confirmationSeconds = incoming.confirmationSeconds;
      }
      if (incoming.cooldownSeconds !== undefined) {
        target.cooldownSeconds = incoming.cooldownSeconds;
      }
      if (incoming.minConfidence !== undefined) {
        target.minConfidence = incoming.minConfidence;
      }
      if (incoming.severityOverride !== undefined) {
        target.severityOverride = incoming.severityOverride;
      }
      if (incoming.schedules !== undefined) {
        target.schedules = incoming.schedules;
      }
      if (incoming.extraParams !== undefined) {
        target.extraParams = incoming.extraParams;
      }
    }
  }

  // 2. Apply explicit legacy flat fields (only when provided) into core ruleConfigs entries
  const helmetConfirm =
    legacyFields.helmetConfirmationDuration !== undefined
      ? legacyFields.helmetConfirmationDuration
      : legacyFields.confirmationDuration;

  if (legacyFields.enableNoHelmet !== undefined) {
    touch("NO_HELMET").enabled = legacyFields.enableNoHelmet;
  }
  if (legacyFields.enableNoVest !== undefined) {
    touch("NO_VEST").enabled = legacyFields.enableNoVest;
  }
  if (legacyFields.enableRestrictedArea !== undefined) {
    touch("RESTRICTED_AREA").enabled = legacyFields.enableRestrictedArea;
  }
  if (helmetConfirm !== undefined) {
    touch("NO_HELMET").confirmationSeconds = helmetConfirm;
  }
  if (legacyFields.vestConfirmationDuration !== undefined) {
    touch("NO_VEST").confirmationSeconds = legacyFields.vestConfirmationDuration;
  }
  if (legacyFields.restrictedAreaConfirmationDuration !== undefined) {
    touch("RESTRICTED_AREA").confirmationSeconds =
      legacyFields.restrictedAreaConfirmationDuration;
  }
  if (legacyFields.cooldownDuration !== undefined) {
    for (const code of ["NO_HELMET", "NO_VEST", "RESTRICTED_AREA"]) {
      const incomingRule = incomingRuleConfigs?.find(
        (r) => r.code.trim().toUpperCase() === code,
      );
      if (incomingRule?.cooldownSeconds === undefined) {
        touch(code).cooldownSeconds = legacyFields.cooldownDuration;
      }
    }
  }
  if (legacyFields.confidenceThreshold !== undefined) {
    for (const code of ["NO_HELMET", "NO_VEST", "RESTRICTED_AREA"]) {
      const incomingRule = incomingRuleConfigs?.find(
        (r) => r.code.trim().toUpperCase() === code,
      );
      if (incomingRule?.minConfidence === undefined) {
        touch(code).minConfidence = legacyFields.confidenceThreshold;
      }
    }
  }

  // 3. Derive synced legacy flat fields from ruleConfigs[] (if core rules present)
  const flat: LegacyFlatSafetyFields = { ...legacyFields };
  const noHelmet = byCode.get("NO_HELMET");
  const noVest = byCode.get("NO_VEST");
  const restricted = byCode.get("RESTRICTED_AREA");

  if (noHelmet) {
    if (noHelmet.enabled !== undefined && (!isPartialOverride || flat.enableNoHelmet === undefined)) {
      if (noHelmet.enabled !== null || isPartialOverride) {
        flat.enableNoHelmet = noHelmet.enabled;
      }
    }
    if (
      noHelmet.confirmationSeconds !== undefined &&
      (!isPartialOverride || helmetConfirm === undefined)
    ) {
      if (noHelmet.confirmationSeconds !== null || isPartialOverride) {
        flat.helmetConfirmationDuration = noHelmet.confirmationSeconds;
      }
    }
  }
  if (noVest) {
    if (noVest.enabled !== undefined && (!isPartialOverride || flat.enableNoVest === undefined)) {
      if (noVest.enabled !== null || isPartialOverride) {
        flat.enableNoVest = noVest.enabled;
      }
    }
    if (
      noVest.confirmationSeconds !== undefined &&
      (!isPartialOverride || flat.vestConfirmationDuration === undefined)
    ) {
      if (noVest.confirmationSeconds !== null || isPartialOverride) {
        flat.vestConfirmationDuration = noVest.confirmationSeconds;
      }
    }
  }
  if (restricted) {
    if (
      restricted.enabled !== undefined &&
      (!isPartialOverride || flat.enableRestrictedArea === undefined)
    ) {
      if (restricted.enabled !== null || isPartialOverride) {
        flat.enableRestrictedArea = restricted.enabled;
      }
    }
    if (
      restricted.confirmationSeconds !== undefined &&
      (!isPartialOverride || flat.restrictedAreaConfirmationDuration === undefined)
    ) {
      if (restricted.confirmationSeconds !== null || isPartialOverride) {
        flat.restrictedAreaConfirmationDuration = restricted.confirmationSeconds;
      }
    }
  }

  if (flat.cooldownDuration === undefined && noHelmet?.cooldownSeconds !== undefined) {
    if (noHelmet.cooldownSeconds !== null || isPartialOverride) {
      flat.cooldownDuration =
        noHelmet.cooldownSeconds !== null
          ? Math.round(noHelmet.cooldownSeconds)
          : null;
    }
  }
  if (flat.confidenceThreshold === undefined && noHelmet?.minConfidence !== undefined) {
    if (noHelmet.minConfidence !== null || isPartialOverride) {
      flat.confidenceThreshold = noHelmet.minConfidence;
    }
  }

  // Clean out completely empty override rows if needed while preserving explicit entries
  const ruleConfigs = Array.from(byCode.values()).filter((item) =>
    Object.keys(item).some((k) => k !== "code" && (item as any)[k] !== undefined),
  );

  return { ruleConfigs, flat };
}

function hasRuleOverrideValue(item?: RuleConfigItem): boolean {
  if (!item) return false;
  return (
    (item.enabled !== undefined && item.enabled !== null) ||
    (item.confirmationSeconds !== undefined &&
      item.confirmationSeconds !== null) ||
    (item.cooldownSeconds !== undefined && item.cooldownSeconds !== null) ||
    (item.minConfidence !== undefined && item.minConfidence !== null) ||
    (item.severityOverride !== undefined && item.severityOverride !== null) ||
    (Array.isArray(item.schedules) && item.schedules.length > 0) ||
    (item.extraParams !== undefined &&
      item.extraParams !== null &&
      Object.keys(item.extraParams).length > 0)
  );
}

/**
 * 3-Tier Effective Rule Resolver:
 * Catalog Default -> Site ruleConfigs[] -> Zone ruleConfigs[] -> Camera ruleConfigs[]
 */
export function resolveEffectiveRuleConfigs(params: {
  catalog: SafetyRuleCatalogItem[];
  siteRuleConfigs?: RuleConfigItem[];
  siteLegacy?: LegacyFlatSafetyFields | null;
  zoneRuleConfigs?: RuleConfigItem[];
  cameraRuleConfigs?: RuleConfigItem[];
  cameraLegacy?: LegacyFlatSafetyFields | null;
  modelCapabilities?: ModelCapabilityManifest | null;
}): EffectiveRuleConfigItem[] {
  const {
    catalog,
    siteRuleConfigs = [],
    siteLegacy,
    zoneRuleConfigs = [],
    cameraRuleConfigs = [],
    cameraLegacy,
    modelCapabilities,
  } = params;

  const siteMap = new Map(
    siteRuleConfigs.map((r) => [r.code.trim().toUpperCase(), r]),
  );
  const zoneMap = new Map(
    zoneRuleConfigs.map((r) => [r.code.trim().toUpperCase(), r]),
  );
  const cameraMap = new Map(
    cameraRuleConfigs.map((r) => [r.code.trim().toUpperCase(), r]),
  );

  // Inject legacy flat overrides for core rules when JSON array doesn't carry them
  const applyLegacyFallback = (
    targetMap: Map<string, RuleConfigItem>,
    legacy?: LegacyFlatSafetyFields | null,
  ) => {
    if (!legacy) return;
    const ensure = (code: string) => {
      const existing = targetMap.get(code) ?? { code };
      targetMap.set(code, existing);
      return existing;
    };
    const helmetConfirm =
      legacy.helmetConfirmationDuration !== undefined
        ? legacy.helmetConfirmationDuration
        : legacy.confirmationDuration;

    if (legacy.enableNoHelmet !== undefined && legacy.enableNoHelmet !== null) {
      const item = ensure("NO_HELMET");
      if (item.enabled === undefined || item.enabled === null) {
        item.enabled = legacy.enableNoHelmet;
      }
    }
    if (legacy.enableNoVest !== undefined && legacy.enableNoVest !== null) {
      const item = ensure("NO_VEST");
      if (item.enabled === undefined || item.enabled === null) {
        item.enabled = legacy.enableNoVest;
      }
    }
    if (
      legacy.enableRestrictedArea !== undefined &&
      legacy.enableRestrictedArea !== null
    ) {
      const item = ensure("RESTRICTED_AREA");
      if (item.enabled === undefined || item.enabled === null) {
        item.enabled = legacy.enableRestrictedArea;
      }
    }
    if (helmetConfirm !== undefined && helmetConfirm !== null) {
      const item = ensure("NO_HELMET");
      if (
        item.confirmationSeconds === undefined ||
        item.confirmationSeconds === null
      ) {
        item.confirmationSeconds = Number(helmetConfirm);
      }
    }
    if (
      legacy.vestConfirmationDuration !== undefined &&
      legacy.vestConfirmationDuration !== null
    ) {
      const item = ensure("NO_VEST");
      if (
        item.confirmationSeconds === undefined ||
        item.confirmationSeconds === null
      ) {
        item.confirmationSeconds = Number(legacy.vestConfirmationDuration);
      }
    }
    if (
      legacy.restrictedAreaConfirmationDuration !== undefined &&
      legacy.restrictedAreaConfirmationDuration !== null
    ) {
      const item = ensure("RESTRICTED_AREA");
      if (
        item.confirmationSeconds === undefined ||
        item.confirmationSeconds === null
      ) {
        item.confirmationSeconds = Number(
          legacy.restrictedAreaConfirmationDuration,
        );
      }
    } else if (
      legacy.restrictedAreaConfirmationDuration === undefined &&
      helmetConfirm !== undefined &&
      helmetConfirm !== null
    ) {
      // Legacy record missing restrictedAreaConfirmationDuration inherits its own helmet duration
      const item = ensure("RESTRICTED_AREA");
      if (
        item.confirmationSeconds === undefined ||
        item.confirmationSeconds === null
      ) {
        item.confirmationSeconds = Number(helmetConfirm);
      }
    }
    if (legacy.cooldownDuration !== undefined && legacy.cooldownDuration !== null) {
      for (const code of ["NO_HELMET", "NO_VEST", "RESTRICTED_AREA"]) {
        const item = ensure(code);
        if (item.cooldownSeconds === undefined || item.cooldownSeconds === null) {
          item.cooldownSeconds = Number(legacy.cooldownDuration);
        }
      }
    }
    if (
      legacy.confidenceThreshold !== undefined &&
      legacy.confidenceThreshold !== null
    ) {
      for (const code of ["NO_HELMET", "NO_VEST", "RESTRICTED_AREA"]) {
        const item = ensure(code);
        if (item.minConfidence === undefined || item.minConfidence === null) {
          item.minConfidence = Number(legacy.confidenceThreshold);
        }
      }
    }
  };

  applyLegacyFallback(siteMap, siteLegacy);
  applyLegacyFallback(cameraMap, cameraLegacy);

  const supportedSet = new Set(
    (
      modelCapabilities?.supportedRuleCodes ??
      DEFAULT_MODEL_CAPABILITIES.supportedRuleCodes
    ).map((c) => c.trim().toUpperCase()),
  );

  return catalog
    .filter((entry) => !entry.isArchived)
    .sort((a, b) => a.sortOrder - b.sortOrder || a.code.localeCompare(b.code))
    .map((entry) => {
      const code = entry.code.trim().toUpperCase();
      const s = siteMap.get(code);
      const z = zoneMap.get(code);
      const c = cameraMap.get(code);

      let effectiveSource: RuleConfigSource = RULE_CONFIG_SOURCE.CATALOG_DEFAULT;
      if (hasRuleOverrideValue(s)) effectiveSource = RULE_CONFIG_SOURCE.SITE_LEVEL;
      if (hasRuleOverrideValue(z)) effectiveSource = RULE_CONFIG_SOURCE.ZONE_OVERRIDE;
      if (hasRuleOverrideValue(c)) effectiveSource = RULE_CONFIG_SOURCE.CAMERA_OVERRIDE;

      const pick = <T>(
        fallback: T,
        ...candidates: Array<T | null | undefined>
      ): T => {
        for (const val of candidates) {
          if (val !== undefined && val !== null) return val;
        }
        return fallback;
      };

      const enabled = pick(
        Boolean(entry.defaultParams.enabled),
        c?.enabled,
        z?.enabled,
        s?.enabled,
      );
      const confirmationSeconds = Number(
        pick(
          entry.defaultParams.confirmationSeconds ?? 2,
          c?.confirmationSeconds,
          z?.confirmationSeconds,
          s?.confirmationSeconds,
        ),
      );
      const cooldownSeconds = Number(
        pick(
          entry.defaultParams.cooldownSeconds ?? 30,
          c?.cooldownSeconds,
          z?.cooldownSeconds,
          s?.cooldownSeconds,
        ),
      );
      const minConfidence = Number(
        pick(
          entry.defaultParams.minConfidence ?? 0.65,
          c?.minConfidence,
          z?.minConfidence,
          s?.minConfidence,
        ),
      );
      const severityOverride = pick<
        "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | null
      >(null, c?.severityOverride, z?.severityOverride, s?.severityOverride);

      const schedules: RuleScheduleItem[] =
        (Array.isArray(c?.schedules) ? c.schedules : undefined) ??
        (Array.isArray(z?.schedules) ? z.schedules : undefined) ??
        (Array.isArray(s?.schedules) ? s.schedules : undefined) ??
        [];

      const extraParams: Record<string, unknown> = {
        ...(s?.extraParams && typeof s.extraParams === "object" ? s.extraParams : {}),
        ...(z?.extraParams && typeof z.extraParams === "object" ? z.extraParams : {}),
        ...(c?.extraParams && typeof c.extraParams === "object" ? c.extraParams : {}),
      };

      return {
        code,
        category: entry.category,
        displayNameVi: entry.displayNameVi,
        displayNameEn: entry.displayNameEn,
        icon: entry.icon,
        colorHex: entry.colorHex,
        defaultSeverity: entry.defaultSeverity,
        enabled,
        confirmationSeconds,
        cooldownSeconds,
        minConfidence,
        severityOverride,
        effectiveSeverity: severityOverride ?? entry.defaultSeverity,
        schedules,
        extraParams,
        effectiveSource,
        modelSupported: supportedSet.has(code),
        isArchived: entry.isArchived,
        sortOrder: entry.sortOrder,
      };
    });
}
