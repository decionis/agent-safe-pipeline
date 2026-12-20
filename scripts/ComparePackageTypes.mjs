import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import ts from "typescript";

// Read the actual import/types branches. A new conditional surface may be added
// (e.g. production), but every previously published branch must still resolve.
export function packageEntries(directory) {
  const pkg = JSON.parse(readFileSync(join(directory, "package.json"), "utf8"));
  if (pkg.type !== "module" || pkg.sideEffects !== false || !pkg.exports?.["."])
    throw Error("Preserve the ESM root and sideEffects metadata");
  const entries = new Map();
  function visit(subpath, conditions, branch) {
    if (!branch || typeof branch !== "object")
      throw Error("Expected a types/import export for " + subpath);
    const keys = Object.keys(branch);
    const file = (target) => {
      if (
        typeof target !== "string" ||
        !target.startsWith("./") ||
        target.split("/").includes("..") ||
        !existsSync(join(directory, target))
      )
        throw Error("Broken package target for " + subpath + ": " + target);
      return resolve(directory, target);
    };
    if (
      !branch.types ||
      !branch.import ||
      !/\.d\.(?:ts|mts)$/.test(branch.types) ||
      !/\.(?:js|mjs)$/.test(branch.import) ||
      keys.indexOf("types") > keys.indexOf("import")
    )
      throw Error("Missing or misordered declaration/import conditions for " + subpath);
    entries.set([subpath, ...conditions].join(" "), {
      types: file(branch.types),
      runtime: file(branch.import),
    });
    for (const key of keys) {
      if (key === "types" || key === "import") continue;
      if (typeof branch[key] === "string") file(branch[key]);
      else visit(subpath, [...conditions, key], branch[key]);
    }
  }
  for (const [subpath, branch] of Object.entries(pkg.exports)) visit(subpath, [], branch);
  if (
    resolve(directory, pkg.main) !== entries.get(".").runtime ||
    resolve(directory, pkg.types) !== entries.get(".").types
  )
    throw Error("Align main/types with the default root export");
  return entries;
}

// Two separately published copies of the same class have nominally distinct
// private slots. Compare the public API, retaining protected members for subclass
// consumers. Rewrite method declarations as callable properties so a narrower
// argument cannot pass via TypeScript's historical method bivariance.
function publicDeclarations(file, source) {
  const ast = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const edits = [];
  function visit(node) {
    if (ts.isClassDeclaration(node) || ts.isInterfaceDeclaration(node)) {
      const methods = new Map();
      for (const member of node.members) {
        const modifiers = member.modifiers ?? [];
        const privateMember =
          modifiers.some((m) => m.kind === ts.SyntaxKind.PrivateKeyword) ||
          (member.name && ts.isPrivateIdentifier(member.name));
        if (privateMember && !ts.isConstructorDeclaration(member)) {
          edits.push([member.getStart(ast), member.end, ""]);
          continue;
        }
        if (!ts.isMethodDeclaration(member) && !ts.isMethodSignature(member)) {
          for (const modifier of modifiers)
            if (modifier.kind === ts.SyntaxKind.ProtectedKeyword)
              edits.push([modifier.getStart(ast), modifier.end, "public"]);
          continue;
        }
        const name = member.name.getText(ast);
        const prefix = modifiers.some((m) => m.kind === ts.SyntaxKind.StaticKeyword)
          ? "static "
          : "";
        const optional = member.questionToken ? "?" : "";
        const key = prefix + name + optional;
        const group = methods.get(key) ?? [];
        group.push({
          member,
          call: source
            .slice((member.questionToken ?? member.name).end, member.end)
            .trim()
            .replace(/;$/, ""),
        });
        methods.set(key, group);
      }
      for (const [key, group] of methods) {
        for (const [index, { member }] of group.entries())
          edits.push([
            member.getStart(ast),
            member.end,
            index === 0 ? key + ": { " + group.map((m) => m.call + ";").join(" ") + " };" : "",
          ]);
      }
    } else ts.forEachChild(node, visit);
  }
  visit(ast);
  for (const [start, end, value] of edits.sort((a, b) => b[0] - a[0]))
    source = source.slice(0, start) + value + source.slice(end);
  return source;
}

export function comparePackageTypes(previous, candidate) {
  const before = packageEntries(previous),
    after = packageEntries(candidate);
  const options = {
    strict: true,
    exactOptionalPropertyTypes: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    skipLibCheck: true,
    types: [],
    noEmit: true,
  };
  const host = ts.createCompilerHost(options);
  const read = host.readFile;
  host.readFile = (file) => {
    const contents = read(file);
    if (
      contents !== undefined &&
      file.endsWith(".d.ts") &&
      [previous, candidate].some((dir) => file.startsWith(resolve(dir) + sep))
    )
      return publicDeclarations(file, contents);
    return contents;
  };
  const paths = [...before.values(), ...after.values()].map((entry) => entry.types);
  const program = ts.createProgram(paths, options, host);
  const checker = program.getTypeChecker();
  const exportsOf = (file) => {
    const module = program.getSourceFile(file);
    const symbol = module && checker.getSymbolAtLocation(module);
    if (!symbol) throw Error("Declaration entry is not an ESM module: " + file);
    return new Map(
      checker
        .getExportsOfModule(symbol)
        .map((s) => [s.name, s.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(s) : s]),
    );
  };
  const errors = [];
  const probes = new Map();
  const relativeImport = (from, to) => {
    const name = relative(dirname(from), to)
      .replaceAll("\\\\", "/")
      .replace(/\\.d\\.ts$/, ".js");
    return name.startsWith(".") ? name : "./" + name;
  };
  function genericProbe(decl, parameters, currentEntry, nextEntry, name, label, compareInputs) {
    const source = decl.getSourceFile();
    const path = join(dirname(source.fileName), "__compat_" + probes.size + ".mts");
    const imports = source.statements
      .filter(ts.isImportDeclaration)
      .map((statement) => statement.getText(source));
    const localTypes = source.statements
      .filter((s) => s.name && s.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword))
      .map((s) => s.name.getText(source));
    if (localTypes.length)
      imports.push(
        "import type { " +
          [...new Set(localTypes)].join(", ") +
          " } from " +
          JSON.stringify(relativeImport(path, source.fileName)) +
          ";",
      );
    const params = parameters.map((p) => p.getText(source)).join(", ");
    const args = parameters.map((p) => p.name.text).join(", ");
    const old = "Before." + name + "<" + args + ">",
      next = "After." + name + "<" + args + ">";
    probes.set(path, {
      label,
      source:
        imports.join("\n") +
        "\nimport type * as Before from " +
        JSON.stringify(relativeImport(path, currentEntry)) +
        ";\nimport type * as After from " +
        JSON.stringify(relativeImport(path, nextEntry)) +
        ";\nfunction compare<" +
        params +
        ">(old:" +
        old +
        ",next:" +
        next +
        ") { const forward:" +
        old +
        "=next; " +
        (compareInputs ? "const backward:" + next + "=old;" : "") +
        " }",
    });
  }
  for (const [key, entry] of before) {
    if (!after.has(key)) {
      errors.push("Removed export condition: " + key);
      continue;
    }
    const previousExports = exportsOf(entry.types),
      candidateExports = exportsOf(after.get(key).types);
    for (const [name, oldSymbol] of previousExports) {
      const next = candidateExports.get(name),
        label = key + " " + name;
      if (!next) {
        errors.push("Removed export: " + label);
        continue;
      }
      if (oldSymbol.flags & ts.SymbolFlags.Value) {
        const value = (s) =>
          checker.getTypeOfSymbolAtLocation(s, s.valueDeclaration ?? s.declarations[0]);
        if (
          !(next.flags & ts.SymbolFlags.Value) ||
          !checker.isTypeAssignableTo(value(next), value(oldSymbol))
        )
          errors.push("Incompatible value or call signature: " + label);
      }
      if (oldSymbol.flags & ts.SymbolFlags.Type) {
        const declaration = oldSymbol.declarations.find((d) => d.typeParameters?.length);
        if (declaration && next.flags & ts.SymbolFlags.Type) {
          genericProbe(
            declaration,
            declaration.typeParameters,
            entry.types,
            after.get(key).types,
            name,
            label,
            !(oldSymbol.flags & ts.SymbolFlags.Class),
          );
          continue;
        }
        const oldType = checker.getDeclaredTypeOfSymbol(oldSymbol),
          nextType = checker.getDeclaredTypeOfSymbol(next);
        if (
          !(next.flags & ts.SymbolFlags.Type) ||
          !checker.isTypeAssignableTo(nextType, oldType) ||
          (!(oldSymbol.flags & ts.SymbolFlags.Class) &&
            !checker.isTypeAssignableTo(oldType, nextType))
        )
          errors.push("Incompatible declared type: " + label);
      }
    }
  }
  if (probes.size) {
    const fileExists = host.fileExists,
      readPublic = host.readFile;
    host.fileExists = (file) => probes.has(file) || fileExists(file);
    host.readFile = (file) => probes.get(file)?.source ?? readPublic(file);
    const comparison = ts.createProgram([...probes.keys()], options, host);
    for (const [file, probe] of probes) {
      const diagnostics = comparison.getSemanticDiagnostics(comparison.getSourceFile(file));
      if (diagnostics.length)
        errors.push(
          "Incompatible generic type: " +
            probe.label +
            " (" +
            ts.flattenDiagnosticMessageText(diagnostics[0].messageText, " ") +
            ")",
        );
    }
  }
  return errors;
}
