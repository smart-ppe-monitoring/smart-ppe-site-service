import { ConfigResolutionSource } from "./safety-rule.constant";
import {
  EffectiveRuleConfigItem,
  ModelCapabilityManifest,
  RuleConfigItem,
} from "../../common/constants/rule-catalog.constant";

export interface UpdateSiteSafetyConfigDto {
  confidenceThreshold?: number;
  helmetConfirmationDuration?: number;
  confirmationDuration?: number;
  vestConfirmationDuration?: number;
  restrictedAreaConfirmationDuration?: number;
  cooldownDuration?: number;
  enableNoHelmet?: boolean;
  enableNoVest?: boolean;
  enableRestrictedArea?: boolean;
  ruleConfigs?: RuleConfigItem[];
  modelVersionId?: string | null;
}

export interface UpdateZoneSafetyConfigDto {
  ruleConfigs?: RuleConfigItem[];
  modelVersionId?: string | null;
}

export interface UpdateCameraSafetyConfigDto {
  confidenceThreshold?: number | null;
  helmetConfirmationDuration?: number | null;
  confirmationDuration?: number | null;
  vestConfirmationDuration?: number | null;
  restrictedAreaConfirmationDuration?: number | null;
  cooldownDuration?: number | null;
  enableNoHelmet?: boolean | null;
  enableNoVest?: boolean | null;
  enableRestrictedArea?: boolean | null;
  ruleConfigs?: RuleConfigItem[];
  modelVersionId?: string | null;
}

export interface EffectiveSafetyConfigQueryDto {
  siteId?: string;
  zoneId?: string;
  cameraId?: string;
}

export interface ResolvedAiModelVersionDto {
  id: string;
  modelId: string;
  modelName: string;
  modelCode: string;
  version: string;
  modelPath?: string | null;
  framework: string;
  inputSize: string;
  status: string;
  metrics: unknown;
  capabilities?: ModelCapabilityManifest | null;
}

export interface ResolvedRestrictedAreaDto {
  id: string;
  name: string;
  zoneId: string | null;
  boundary: unknown;
  status: string;
}

export interface EffectiveSafetyConfigResultDto {
  siteId: string;
  siteName: string | null;
  siteCode: string | null;
  zoneId?: string | null;
  cameraId: string | null;
  cameraName: string | null;
  cameraCode: string | null;
  confidenceThreshold: number;
  helmetConfirmationDuration: number;
  confirmationDuration: number;
  vestConfirmationDuration: number;
  restrictedAreaConfirmationDuration: number;
  cooldownDuration: number;
  rules: {
    enableNoHelmet: boolean;
    enableNoVest: boolean;
    enableRestrictedArea: boolean;
  };
  ruleConfigs?: EffectiveRuleConfigItem[];
  configVersion?: number;
  modelVersion: ResolvedAiModelVersionDto | null;
  restrictedAreas: ResolvedRestrictedAreaDto[];
  captureFps?: number;
  roiPolygon?: any;
  roiPolygons?: any;
  motionSensitivity?: number;
  source: ConfigResolutionSource;
  resolvedAt: string;
}

export interface SiteSafetyConfigItemDto {
  id: string;
  siteId: string;
  confidenceThreshold: number;
  helmetConfirmationDuration: number;
  confirmationDuration: number;
  vestConfirmationDuration: number;
  restrictedAreaConfirmationDuration: number;
  cooldownDuration: number;
  enableNoHelmet: boolean;
  enableNoVest: boolean;
  enableRestrictedArea: boolean;
  ruleConfigs?: RuleConfigItem[];
  configVersion?: number;
  modelVersionId: string | null;
  updatedBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ZoneSafetyConfigItemDto {
  id: string;
  zoneId: string;
  siteId?: string;
  ruleConfigs: RuleConfigItem[];
  configVersion: number;
  modelVersionId: string | null;
  updatedBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CameraSafetyConfigItemDto {
  id: string;
  cameraId: string;
  confidenceThreshold: number | null;
  helmetConfirmationDuration: number | null;
  confirmationDuration: number | null;
  vestConfirmationDuration: number | null;
  restrictedAreaConfirmationDuration: number | null;
  cooldownDuration: number | null;
  enableNoHelmet: boolean | null;
  enableNoVest: boolean | null;
  enableRestrictedArea: boolean | null;
  ruleConfigs?: RuleConfigItem[];
  configVersion?: number;
  modelVersionId: string | null;
  createdAt: string;
  updatedAt: string;
}
