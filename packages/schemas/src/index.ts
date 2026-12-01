import { Actor } from '@scope-guard/audit';
import { RawRule } from '@scope-guard/scope';
import { z } from 'zod';

export const CreateEngagementInput = z
  .object({
    name: z.string().min(1).max(120),
    description: z.string().max(1000).default(''),
    actor: Actor,
  })
  .strict();
export type CreateEngagementInput = z.infer<typeof CreateEngagementInput>;

export const CreateScopeVersionInput = z
  .object({
    actor: Actor,
    notBefore: z.number().int().nonnegative(),
    notAfter: z.number().int().nonnegative(),
    rules: z.array(RawRule).min(1).max(1000),
  })
  .strict()
  .refine(v => v.notBefore < v.notAfter, {
    message: 'notAfter must be after notBefore',
    path: ['notAfter'],
  });
export type CreateScopeVersionInput = z.infer<typeof CreateScopeVersionInput>;

export const ApproveScopeVersionInput = z
  .object({
    actor: Actor,
  })
  .strict();
export type ApproveScopeVersionInput = z.infer<typeof ApproveScopeVersionInput>;

export const StartRunInput = z
  .object({
    actor: Actor,
    tool: z.string().min(1).max(64),
    target: z.string().min(1).max(2048),
  })
  .strict();
export type StartRunInput = z.infer<typeof StartRunInput>;
