const fs = require("node:fs");
const path = require("node:path");

const directory = process.argv[2];
for (const role of [0, 1]) {
  for (const department of [1, 2]) {
    for (const authorized of [0, 1]) {
      const name = [role, department, authorized].join("") + ".json";
      const fixture = { role, department, authorized };
      fs.writeFileSync(path.join(directory, name), JSON.stringify(fixture));
    }
  }
}
