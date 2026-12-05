import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import {
  EXECUTION_FAILED_MESSAGE,
  UNAUDITED_FINISH_MESSAGE,
} from '@/lib/run-messages';
import { RunOutput } from '../run-output';

const toolOutput = {
  ok: false,
  summary: 'TCP 127.0.0.1:9 (127.0.0.1) unreachable (3ms)',
  data: { reachable: false, host: '127.0.0.1', port: 9 },
};

const storedFailure = (error: string, output: unknown = toolOutput): string =>
  JSON.stringify({ output, error, exitCode: 1 });

describe('RunOutput', () => {
  it('shows the tool output, not the stored wrapper, for an unaudited run', () => {
    const html = renderToStaticMarkup(
      <RunOutput outputText={storedFailure(UNAUDITED_FINISH_MESSAGE)} />
    );

    const outputAt = html.indexOf('unreachable');
    const warningAt = html.indexOf('cannot be proven');
    // The tool's result, and the warning beneath it.
    expect(outputAt).toBeGreaterThan(-1);
    expect(warningAt).toBeGreaterThan(outputAt);
    // The wrapper's own fields stay out of the card.
    expect(html).not.toContain('exitCode');
    expect(html).not.toContain('"output"');
    // The reason is stated once, by the note, not echoed from the stored JSON.
    expect(html.match(/no record of it/g)).toHaveLength(1);
    expect(html).not.toContain(UNAUDITED_FINISH_MESSAGE);
    // Announced, not only coloured.
    expect(html).toContain('role="status"');
    // The scope tip belongs to a different situation and stays out.
    expect(html).not.toContain('RESOLVED_IP_OUT_OF_SCOPE means');
  });

  it('says a run that threw has no output to review', () => {
    const html = renderToStaticMarkup(
      <RunOutput
        outputText={JSON.stringify({ error: EXECUTION_FAILED_MESSAGE })}
      />
    );

    expect(html).toContain('did not execute');
    expect(html).not.toContain('<pre');
    expect(html).not.toContain('cannot be proven');
  });

  it('does not warn when a tool merely quotes the message', () => {
    const html = renderToStaticMarkup(
      <RunOutput
        outputText={JSON.stringify({
          ok: true,
          summary: `matched the wording: ${UNAUDITED_FINISH_MESSAGE}`,
        })}
      />
    );

    expect(html).toContain('matched the wording');
    expect(html).not.toContain('cannot be proven');
  });

  it('leaves an audited run without the warning', () => {
    const html = renderToStaticMarkup(
      <RunOutput outputText={JSON.stringify({ ok: true })} />
    );

    expect(html).toContain('ok');
    expect(html).not.toContain('cannot be proven');
    expect(html).not.toContain('role="status"');
  });

  it('explains a domain resolved outside the scope', () => {
    const html = renderToStaticMarkup(
      <RunOutput
        outputText={JSON.stringify({
          ok: false,
          error: 'RESOLVED_IP_OUT_OF_SCOPE',
          summary: 'example.test resolved to 10.0.0.7',
        })}
      />
    );

    expect(html).toContain('RESOLVED_IP_OUT_OF_SCOPE means');
    // A reason the card does not explain leaves the record alone.
    expect(html).toContain('example.test resolved to 10.0.0.7');
    expect(html).not.toContain('cannot be proven');
  });
});
