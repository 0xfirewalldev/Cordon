import { Actor } from '@scope-guard/audit';
import { RawRule } from '@scope-guard/scope';
import { z } from 'zod';

export const EngagementRoleSchema = z.enum(['lead', 'approver', 'tester']);
export type EngagementRoleInput = z.infer<typeof EngagementRoleSchema>;

export const EngagementStatusTransitionSchema = z.enum([
  'active',
  'paused',
  'closed',
]);
export type EngagementStatusTransitionInput = z.infer<
  typeof EngagementStatusTransitionSchema
>;

export const CreateEngagementInput = z
  .object({
    name: z
      .string()
      .trim()
      .min(1)
      .max(120)
      .regex(
        /^[^\r\n\0\x01-\x1f\x7f]+$/,
        'Engagement name must not contain newlines or control characters'
      ),
    description: z.string().max(1000).default(''),
  })
  .strict();
export type CreateEngagementInput = z.infer<typeof CreateEngagementInput>;

export const UpdateEngagementStatusInput = z
  .object({
    status: EngagementStatusTransitionSchema,
    reason: z.string().trim().min(1).max(500).optional(),
  })
  .strict();
export type UpdateEngagementStatusInput = z.infer<
  typeof UpdateEngagementStatusInput
>;

export const AssignMemberInput = z
  .object({
    actor: Actor,
    role: EngagementRoleSchema,
  })
  .strict();
export type AssignMemberInput = z.infer<typeof AssignMemberInput>;

export const MAX_SCOPE_WINDOW_MS = 90 * 24 * 60 * 60 * 1000;

export const CreateScopeVersionInput = z
  .object({
    notBefore: z.number().int().nonnegative(),
    notAfter: z.number().int().nonnegative(),
    rules: z.array(RawRule).min(1).max(1000),
  })
  .strict()
  .refine(v => v.notBefore < v.notAfter, {
    message: 'notAfter must be after notBefore',
    path: ['notAfter'],
  })
  .refine(v => v.notAfter - v.notBefore <= MAX_SCOPE_WINDOW_MS, {
    message: 'Scope validity window cannot exceed 90 days',
    path: ['notAfter'],
  });
export type CreateScopeVersionInput = z.infer<typeof CreateScopeVersionInput>;

export const ApproveScopeVersionInput = z.object({}).strict();
export type ApproveScopeVersionInput = z.infer<typeof ApproveScopeVersionInput>;

export const StartRunInput = z
  .object({
    tool: z.string().min(1).max(64),
    target: z.string().min(1).max(2048),
  })
  .strict();
export type StartRunInput = z.infer<typeof StartRunInput>;
