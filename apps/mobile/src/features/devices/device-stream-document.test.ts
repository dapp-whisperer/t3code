import * as NodeVM from "node:vm";
import { describe, expect, it } from "vite-plus/test";

import { deviceStreamDocument } from "./device-stream-document";

describe("native device stream document", () => {
  it("keeps ticket and device values from terminating the embedded script", () => {
    const deviceId = '</script><script>alert("device")</script>';
    const configuration = JSON.stringify({ deviceId, ticket: "<ticket>" });
    const html = deviceStreamDocument(
      configuration,
      "var T3DeviceStream={start(input){return input}};",
    );
    const parts = html.split("<script>");
    expect(parts).toHaveLength(2);
    const script = parts[1]!.split("</script>");
    expect(script).toHaveLength(2);
    const input: unknown = NodeVM.runInNewContext(script[0]!, {
      window: { addEventListener() {} },
    });
    expect(input).toEqual({ deviceId, ticket: "<ticket>" });
  });
});
