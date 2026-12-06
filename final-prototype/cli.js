const fs = require('fs');
const path = require('path');

global.window = global;
require('./ml-engine.js');
const ML = global.window.SentinelML;

const args = process.argv.slice(2);

function getArg(flag) {
  const idx = args.indexOf(flag);
  return idx !== -1 && idx + 1 < args.length ? args[idx + 1] : null;
}

const csvPath = getArg('--csv');
const predictPayload = getArg('--predict');

let datasetRows = null;
let sourceName = 'Built-in Cyber Dataset';

if (csvPath) {
  const resolved = path.resolve(csvPath);
  if (!fs.existsSync(resolved)) {
    console.error(`Error: CSV file not found: ${resolved}`);
    process.exit(1);
  }
  const raw = fs.readFileSync(resolved, 'utf8').trim();
  const lines = raw.split(/\r?\n/).map((line) => line.split(','));
  if (lines.length < 9) {
    console.error('Error: CSV must contain a header row and at least 8 data rows.');
    process.exit(1);
  }
  datasetRows = lines.slice(1);
  sourceName = path.basename(resolved);
}

const { results, trainCount, testCount } = ML.runAllModels(datasetRows);

console.log('\n============================================================');
console.log('  CSTD Sentinel AI — Terminal ML Benchmark');
console.log(`  Dataset: ${sourceName} (${trainCount} train / ${testCount} test)`);
console.log('============================================================\n');

const tableRows = results.map((m, i) => ({
  Rank: i + 1,
  Model: m.model,
  Type: m.type,
  'Accuracy (%)': m.accuracy,
  'Precision (%)': m.precision,
  'Recall (%)': m.recall,
  'F1 (%)': m.f1,
  'AUC (%)': m.auc,
}));
console.table(tableRows);

const best = results[0];
console.log(`Highest Accuracy Method: ${best.model} (${best.accuracy}%)\n`);

console.log(`Confusion Matrix (${best.model}):`);
const cmRows = {};
ML.CLASSES.forEach((actual) => {
  cmRows[actual] = {};
  ML.CLASSES.forEach((pred) => {
    cmRows[actual][`Pred:${pred}`] = best.matrix[actual][pred] || 0;
  });
});
console.table(cmRows);

if (predictPayload) {
  const features = ML.extractFeatures(predictPayload);
  const heuristic = ML.classifyHeuristic(predictPayload);
  console.log(`\nPayload Inspection: ${predictPayload}`);
  console.log(`Heuristic Label: ${heuristic.label} | Risk Score: ${heuristic.riskScore}% | Entropy: ${heuristic.entropy}\n`);
  const predRows = results.map((m) => {
    const p = m.instance.predict(features.vector);
    return {
      Model: m.model,
      Prediction: p.label,
      'Confidence (%)': (p.confidence * 100).toFixed(2),
    };
  });
  console.table(predRows);
}
