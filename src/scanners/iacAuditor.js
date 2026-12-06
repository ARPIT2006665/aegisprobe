import fs from 'node:fs/promises';
import path from 'node:path';
import { createFinding } from '../core/scoring.js';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  '.next',
  'dist',
  'build',
  'coverage',
  '.aegisprobe',
  '__pycache__',
  '.venv',
  'venv',
]);

function isCommentOrIgnored(line) {
  const t = line.trim();
  return !t || t.startsWith('#') || t.startsWith('//') || t.includes('aegis-ignore');
}

function isDockerfilePath(relPath) {
  const base = path.basename(relPath).toLowerCase();
  return base === 'dockerfile' || base.startsWith('dockerfile.') || base.endsWith('.dockerfile') || base === 'containerfile';
}

function isTerraformPath(relPath) {
  const lower = relPath.toLowerCase();
  return lower.endsWith('.tf') || lower.endsWith('.tfvars');
}

function isYamlPath(relPath) {
  const ext = path.extname(relPath).toLowerCase();
  return (ext === '.yml' || ext === '.yaml') && !relPath.replace(/\\/g, '/').includes('.github/workflows/');
}

function auditDockerfile(lines, relPath) {
  const findings = [];
  let hasUserInstruction = false;
  let lastUser = '';

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    if (isCommentOrIgnored(line)) continue;
    const trimmed = line.trim();

    if (/^USER\s+/i.test(trimmed)) {
      hasUserInstruction = true;
      lastUser = trimmed.replace(/^USER\s+/i, '').trim().split(':')[0];
    }

    const fromMatch = trimmed.match(/^FROM\s+(?:--platform=\S+\s+)?([^\s]+)/i);
    if (fromMatch) {
      const imageRef = fromMatch[1];
      if (!imageRef.includes('@sha256:') && (!imageRef.includes(':') || /:latest$/i.test(imageRef)) && imageRef.toLowerCase() !== 'scratch') {
        findings.push(
          createFinding({
            id: 'IAC-DOCKER-LATEST-TAG',
            category: 'Cloud & IaC Security',
            title: `Mutable / Unpinned Container Base Image (${imageRef})`,
            severity: 'LOW',
            description: `Dockerfile uses mutable image tag "${imageRef}" instead of an explicit version or immutable @sha256 digest.`,
            evidence: `${relPath}:${lineNum} | ${trimmed}`,
            remediation: 'Pin container base images to a specific version tag and/or immutable SHA-256 digest.',
            cwe: 'CWE-829',
            location: `${relPath}:${lineNum}`,
          }),
        );
      }
    }

    if (/^(?:RUN\s+.*)(?:curl|wget)[^\n|]*\|\s*(?:ba)?sh\b/i.test(trimmed)) {
      findings.push(
        createFinding({
          id: 'IAC-DOCKER-CURL-PIPE-SHELL',
          category: 'Cloud & IaC Security',
          title: 'Container Build Pipes Remote Script Directly to Shell',
          severity: 'HIGH',
          description: 'RUN step downloads and pipes remote script directly into sh/bash without checksum verification.',
          evidence: `${relPath}:${lineNum} | ${trimmed.slice(0, 120)}`,
          remediation: 'Download verified artifacts, verify SHA-256 checksums/signatures, then execute.',
          cwe: 'CWE-494',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }

    if (/^ADD\s+https?:\/\//i.test(trimmed)) {
      findings.push(
        createFinding({
          id: 'IAC-DOCKER-ADD-REMOTE',
          category: 'Cloud & IaC Security',
          title: 'Dockerfile Uses Remote ADD URL Without Integrity Check',
          severity: 'MEDIUM',
          description: 'ADD from remote URL lacks checksum validation and creates supply-chain MITM/tampering risk.',
          evidence: `${relPath}:${lineNum} | ${trimmed.slice(0, 120)}`,
          remediation: 'Use curl/wget with explicit sha256sum verification instead of remote ADD.',
          cwe: 'CWE-494',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }

    const envSecretMatch = trimmed.match(/^(?:ENV|ARG)\s+([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*(?:=|\s+)\s*['"]?([^'"\s#]+)['"]?/i);
    if (envSecretMatch) {
      const val = envSecretMatch[2];
      if (!val.startsWith('$') && !val.startsWith('<') && !/^(?:changeme|placeholder|example|dummy|none|false|true)$/i.test(val)) {
        findings.push(
          createFinding({
            id: 'IAC-DOCKER-SECRET-ENV',
            category: 'Cloud & IaC Security',
            title: `Hardcoded Secret in Container ${trimmed.split(/\s+/)[0].toUpperCase()} (${envSecretMatch[1]})`,
            severity: 'HIGH',
            description: `Container image manifest embeds static sensitive value for "${envSecretMatch[1]}", baking credentials into image layers.`,
            evidence: `${relPath}:${lineNum} | ${envSecretMatch[1]}=****`,
            remediation: 'Pass runtime secrets via orchestrator secret mounts or --secret build mounts instead of ENV/ARG.',
            cwe: 'CWE-798',
            location: `${relPath}:${lineNum}`,
          }),
        );
      }
    }

    if (/\/var\/run\/docker\.sock/.test(trimmed)) {
      findings.push(
        createFinding({
          id: 'IAC-CONTAINER-DOCKER-SOCK',
          category: 'Cloud & IaC Security',
          title: 'Docker Socket (/var/run/docker.sock) Exposed in Config',
          severity: 'CRITICAL',
          description: 'Mounting or referencing the host Docker daemon socket grants equivalent root control over the host.',
          evidence: `${relPath}:${lineNum} | ${trimmed.slice(0, 120)}`,
          remediation: 'Avoid mounting /var/run/docker.sock inside containers; use rootless builds or Kaniko/BuildKit.',
          cwe: 'CWE-250',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }
  }

  if (!hasUserInstruction || lastUser === 'root' || lastUser === '0') {
    findings.push(
      createFinding({
        id: lastUser === 'root' || lastUser === '0' ? 'IAC-DOCKER-ROOT-USER' : 'IAC-DOCKER-MISSING-USER',
        category: 'Cloud & IaC Security',
        title: lastUser ? 'Container Configured to Run as Root User' : 'Dockerfile Missing Non-Root USER Instruction',
        severity: lastUser ? 'MEDIUM' : 'LOW',
        description: 'Running container processes as UID 0 increases container breakout and host filesystem blast radius.',
        evidence: `${relPath}: ${lastUser ? `USER ${lastUser}` : 'no USER instruction found'}`,
        remediation: 'Create and switch to an unprivileged user (e.g., USER node or USER appuser) at the end of Dockerfile.',
        cwe: 'CWE-250',
        location: relPath,
      }),
    );
  }

  return findings;
}

function auditTerraform(lines, content, relPath) {
  const findings = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    if (isCommentOrIgnored(line)) continue;
    const trimmed = line.trim();

    if (/\bacl\s*=\s*["']public-read(?:-write)?["']/i.test(trimmed) || /\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b/i.test(trimmed)) {
      findings.push(
        createFinding({
          id: 'IAC-TF-PUBLIC-S3',
          category: 'Cloud & IaC Security',
          title: 'Public Cloud Storage Bucket / Disabled Public Access Block',
          severity: 'CRITICAL',
          description: 'Terraform configures public S3 ACLs or disables S3 public access blocks, risking data exposure.',
          evidence: `${relPath}:${lineNum} | ${trimmed.slice(0, 120)}`,
          remediation: 'Set private ACLs and enable all aws_s3_bucket_public_access_block flags.',
          cwe: 'CWE-284',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }

    if (/(?:0\.0\.0\.0\/0|::\/0)/.test(trimmed)) {
      const ctx = lines.slice(Math.max(0, i - 6), Math.min(lines.length, i + 4)).join('\n');
      const isPublicWebOnly = /(?:from_port|to_port)\s*=\s*(?:80|443)\b/.test(ctx) && !/(?:from_port|to_port)\s*=\s*(?:0|22|3389|3306|5432|6379|27017)\b/.test(ctx);
      if (!isPublicWebOnly && /\bingress\b|\bcidr_blocks\b|\bipv6_cidr_blocks\b/i.test(ctx)) {
        findings.push(
          createFinding({
            id: 'IAC-TF-OPEN-CIDR',
            category: 'Cloud & IaC Security',
            title: 'Unrestricted 0.0.0.0/0 Security Group / Firewall Ingress',
            severity: 'HIGH',
            description: 'Infrastructure exposes non-web ports or unrestricted ingress directly to the public internet (0.0.0.0/0).',
            evidence: `${relPath}:${lineNum} | ${trimmed.slice(0, 120)}`,
            remediation: 'Restrict ingress CIDR ranges to trusted corporate VPNs, bastion hosts, or VPC subnets.',
            cwe: 'CWE-284',
            location: `${relPath}:${lineNum}`,
          }),
        );
      }
    }

    if (/\b(?:storage_encrypted|encrypted|kms_key_id)\s*=\s*false\b/i.test(trimmed)) {
      findings.push(
        createFinding({
          id: 'IAC-TF-UNENCRYPTED-STORAGE',
          category: 'Cloud & IaC Security',
          title: 'Unencrypted Cloud Storage Volume / Database',
          severity: 'HIGH',
          description: 'Terraform explicitly disables encryption at rest (`encrypted = false` / `storage_encrypted = false`).',
          evidence: `${relPath}:${lineNum} | ${trimmed}`,
          remediation: 'Enable encryption at rest using cloud-managed or customer-managed KMS keys.',
          cwe: 'CWE-311',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }

    if (/\bpublicly_accessible\s*=\s*true\b/i.test(trimmed)) {
      findings.push(
        createFinding({
          id: 'IAC-TF-PUBLIC-DB',
          category: 'Cloud & IaC Security',
          title: 'Database Configured With Public Internet Accessibility',
          severity: 'HIGH',
          description: 'Database resource sets `publicly_accessible = true`, exposing DB listeners externally.',
          evidence: `${relPath}:${lineNum} | ${trimmed}`,
          remediation: 'Set `publicly_accessible = false` and place databases strictly in private VPC subnets.',
          cwe: 'CWE-284',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }
  }

  if (
    /["']?Effect["']?\s*[:=]\s*["']Allow["'][\s\S]{0,180}["']?Actions?["']?\s*[:=]\s*(?:["']\*["']|\[\s*["']\*["']\s*\])[\s\S]{0,180}["']?Resources?["']?\s*[:=]\s*(?:["']\*["']|\[\s*["']\*["']\s*\])/i.test(content) ||
    (/actions\s*=\s*\[\s*"\*"\s*\][\s\S]{0,140}resources\s*=\s*\[\s*"\*"\s*\]/i.test(content) && !/effect\s*=\s*["']Deny["']/i.test(content))
  ) {
    findings.push(
      createFinding({
        id: 'IAC-TF-IAM-WILDCARD',
        category: 'Cloud & IaC Security',
        title: 'Overly Permissive IAM Policy With Full Wildcard (*:*)',
        severity: 'HIGH',
        description: 'IAM policy grants wildcard Action="*" on Resource="*", violating least-privilege isolation.',
        evidence: `${relPath} defines wildcard Allow policy`,
        remediation: 'Scope IAM actions and target ARNs to the minimal operations required.',
        cwe: 'CWE-269',
        location: relPath,
      }),
    );
  }

  return findings;
}

function auditContainerOrK8sYaml(lines, content, relPath) {
  const isComposeOrK8s = /\b(?:apiVersion|kind|services)\s*:/.test(content) &&
    /\b(?:image|containers|privileged|hostNetwork|rules|verbs|volumes)\s*:/.test(content);
  const isAnsibleOrCfn = /\bAWSTemplateFormatVersion\b/i.test(content) ||
    /\bhosts\s*:\s*\S+[\s\S]*\btasks\s*:/i.test(content);
  if (!isComposeOrK8s && !isAnsibleOrCfn) return [];

  const findings = [];
  for (let i = 0; isComposeOrK8s && i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    if (isCommentOrIgnored(line)) continue;
    const trimmed = line.trim();

    if (/^\s*privileged\s*:\s*true\b/i.test(line)) {
      findings.push(
        createFinding({
          id: 'IAC-K8S-PRIVILEGED',
          category: 'Cloud & IaC Security',
          title: 'Privileged Container Mode Enabled (privileged: true)',
          severity: 'CRITICAL',
          description: 'Container disables kernel capability isolation and can escape to the underlying node host.',
          evidence: `${relPath}:${lineNum} | ${trimmed}`,
          remediation: 'Set `privileged: false` and drop unneeded Linux capabilities (`capabilities.drop: ["ALL"]`).',
          cwe: 'CWE-250',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }

    if (/^\s*(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b/i.test(line)) {
      findings.push(
        createFinding({
          id: 'IAC-K8S-HOST-NS',
          category: 'Cloud & IaC Security',
          title: `Shared Host Namespace Enabled (${trimmed.split(':')[0]})`,
          severity: 'HIGH',
          description: 'Sharing host network/PID/IPC namespaces exposes host processes, sockets, and metadata endpoints.',
          evidence: `${relPath}:${lineNum} | ${trimmed}`,
          remediation: 'Remove hostNetwork/hostPID/hostIPC: true unless strictly required by node CNI/monitoring daemons.',
          cwe: 'CWE-250',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }

    if (/^\s*allowPrivilegeEscalation\s*:\s*true\b/i.test(line)) {
      findings.push(
        createFinding({
          id: 'IAC-K8S-PRIV-ESCALATION',
          category: 'Cloud & IaC Security',
          title: 'Container Allows Privilege Escalation',
          severity: 'HIGH',
          description: 'allowPrivilegeEscalation: true allows setuid binaries or child processes to gain extra privileges.',
          evidence: `${relPath}:${lineNum} | ${trimmed}`,
          remediation: 'Set `allowPrivilegeEscalation: false` inside securityContext.',
          cwe: 'CWE-269',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }

    if (/^\s*runAsNonRoot\s*:\s*false\b|^\s*runAsUser\s*:\s*0\b/i.test(line)) {
      findings.push(
        createFinding({
          id: 'IAC-K8S-RUN-AS-ROOT',
          category: 'Cloud & IaC Security',
          title: 'Pod / Container SecurityContext Runs as Root',
          severity: 'MEDIUM',
          description: 'Manifest explicitly configures root execution (`runAsUser: 0` or `runAsNonRoot: false`).',
          evidence: `${relPath}:${lineNum} | ${trimmed}`,
          remediation: 'Set `runAsNonRoot: true` and specify a non-zero UID.',
          cwe: 'CWE-250',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }

    if (/\/var\/run\/docker\.sock/.test(line)) {
      findings.push(
        createFinding({
          id: 'IAC-CONTAINER-DOCKER-SOCK',
          category: 'Cloud & IaC Security',
          title: 'Host Docker Socket (/var/run/docker.sock) Mounted Into Container',
          severity: 'CRITICAL',
          description: 'Container mounts the host Docker daemon socket, enabling trivial host root compromise.',
          evidence: `${relPath}:${lineNum} | ${trimmed.slice(0, 120)}`,
          remediation: 'Remove /var/run/docker.sock volume mount immediately.',
          cwe: 'CWE-250',
          location: `${relPath}:${lineNum}`,
        }),
      );
    }
  }

  if (/\bverbs\s*:\s*\[\s*["']\*["']\s*\]/.test(content) && /\bresources\s*:\s*\[\s*["']\*["']\s*\]/.test(content)) {
    findings.push(
      createFinding({
        id: 'IAC-K8S-RBAC-WILDCARD',
        category: 'Cloud & IaC Security',
        title: 'Kubernetes Wildcard RBAC Role (* verbs on * resources)',
        severity: 'HIGH',
        description: 'Kubernetes Role/ClusterRole grants wildcard permissions across cluster resources.',
        evidence: `${relPath}: RBAC verbs=["*"] & resources=["*"]`,
        remediation: 'Grant explicit least-privilege Kubernetes API groups, resources, and verbs.',
        cwe: 'CWE-269',
        location: relPath,
      }),
    );
  }

  // Ansible & CloudFormation specific checks inside YAML
  if (/\bhosts\s*:\s*\S+[\s\S]*\btasks\s*:/i.test(content) && /\bbecome\s*:\s*(?:yes|true)\b/i.test(content) && /\bshell\s*:/i.test(content)) {
    findings.push(
      createFinding({
        id: 'IAC-ANSIBLE-BECOME-SHELL',
        category: 'Cloud & IaC Security',
        title: 'Ansible Playbook Uses Shell Module With Privilege Escalation',
        severity: 'MEDIUM',
        description: 'Combining `become: yes` with raw `shell:` risks privilege escalation via unescaped Jinja variables.',
        evidence: `${relPath}: become + shell module`,
        remediation: 'Prefer native Ansible modules or `command:` with explicit argument escaping.',
        cwe: 'CWE-78',
        location: relPath,
      }),
    );
  }

  if (/AWSTemplateFormatVersion/i.test(content) && /PublicRead|0\.0\.0\.0\/0/.test(content)) {
    findings.push(
      createFinding({
        id: 'IAC-CFN-PUBLIC-EXPOSURE',
        category: 'Cloud & IaC Security',
        title: 'AWS CloudFormation Template Permits Public Exposure',
        severity: 'HIGH',
        description: 'CloudFormation template configures PublicRead access or open 0.0.0.0/0 CIDR ingress.',
        evidence: `${relPath}: PublicRead or 0.0.0.0/0 detected`,
        remediation: 'Restrict CloudFormation CIDR blocks and enforce private S3 AccessControl.',
        cwe: 'CWE-284',
        location: relPath,
      }),
    );
  }

  return findings;
}

/**
 * Audits a single IaC manifest (Dockerfile, Terraform .tf, Docker Compose, or Kubernetes YAML).
 * @param {string} content
 * @param {string} sourcePath
 */
export function auditIacContent(content, sourcePath) {
  const normalized = String(sourcePath || '').replace(/\\/g, '/');
  const text = String(content || '');
  const lines = text.split(/\r?\n/);

  if (isDockerfilePath(normalized)) return auditDockerfile(lines, normalized);
  if (isTerraformPath(normalized)) return auditTerraform(lines, text, normalized);
  if (isYamlPath(normalized)) return auditContainerOrK8sYaml(lines, text, normalized);
  return [];
}

/**
 * Recursively scans a directory for Infrastructure-as-Code security misconfigurations.
 * @param {string} rootDir
 * @param {{ includeTests?: boolean, maxFileSizeBytes?: number }} [options]
 */
export async function auditIacDirectory(rootDir, options = {}) {
  const resolvedRoot = path.resolve(rootDir || '.');
  const includeTests = Boolean(options.includeTests);
  const maxFileSizeBytes = options.maxFileSizeBytes || 512 * 1024;

  const stat = await fs.stat(resolvedRoot).catch(() => null);
  if (!stat || !stat.isDirectory()) {
    throw new Error(`Directory not found: "${resolvedRoot}"`);
  }

  let filesScanned = 0;
  const findings = [];

  async function walk(currentDir) {
    const entries = await fs.readdir(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(currentDir, entry.name);

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name) || entry.name.startsWith('.')) continue;
        if (!includeTests && (entry.name === 'test' || entry.name === 'tests' || entry.name === '__tests__')) continue;
        await walk(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;
      const relPath = path.relative(resolvedRoot, fullPath).replace(/\\/g, '/');
      if (!isDockerfilePath(relPath) && !isTerraformPath(relPath) && !isYamlPath(relPath)) continue;

      const fileStat = await fs.stat(fullPath).catch(() => null);
      if (!fileStat || fileStat.size === 0 || fileStat.size > maxFileSizeBytes) continue;

      const content = await fs.readFile(fullPath, 'utf8').catch(() => null);
      if (!content) continue;

      filesScanned += 1;
      findings.push(...auditIacContent(content, relPath));
    }
  }

  await walk(resolvedRoot);
  return { rootDir: resolvedRoot, filesScanned, findings };
}
