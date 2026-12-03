"""Rivalutazione offline dei descrittori classici LFW."""
from pathlib import Path
import csv
import hashlib
import json
import platform
import sys
import warnings

import numpy as np
import scipy
import sklearn
import skimage
from scipy.spatial.distance import cdist
from sklearn.datasets import fetch_lfw_people
from sklearn.decomposition import PCA
from skimage.feature import local_binary_pattern

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[3]
ORIGINAL = ROOT / 'experiments/07_descrittori_locali'
sys.path[:0] = [str(ROOT), str(ORIGINAL)]
from core.dataset import _dividi
import descrittori
from ricerca_parametri import CONFIG_HOG, CONFIG_LBP, predici


def csv_file(name, rows):
    with (OUT / name).open('w') as f:
        w = csv.DictWriter(f, rows[0], lineterminator='\n')
        w.writeheader()
        w.writerows(rows)


def lbp_fast(images, parameters):
    p, radius, method, (gh, gw) = parameters
    bins = descrittori.n_bins_lbp(p, method)
    h, w = images.shape[1:]
    # Same block limits as the original integer slices, even at a partial edge.
    y = ((np.arange(h) + 1) * gh - 1) // h
    x = ((np.arange(w) + 1) * gw - 1) // w
    offsets = bins * (y[:, None] * gw + x[None, :])
    features = np.empty((len(images), gh * gw * bins), dtype=float)
    for i, image in enumerate(images):
        codes = local_binary_pattern(image, p, radius, method=method)
        counts = np.bincount((offsets + codes.astype(int)).ravel(), minlength=features.shape[1])
        features[i] = counts / (counts.sum() + 1e-9)
    # Independent check using the literal block-wise histogram of the old experiment.
    n = min(5, len(images))
    np.testing.assert_array_equal(features[:n], descrittori.lbp(images[:n], *parameters))
    return features


def describe(method, images, par):
    if method == 'LBP':
        return lbp_fast(images, par)
    return descrittori.hog_feat(images, *par)


def predict(features, gallery, probes, labels, metric):
    gf, pf = features[gallery], features[probes]
    if metric == 'chi2':
        return predici(gf, labels[gallery], pf, descrittori.dist_chi2)
    # cdist does not build a 3-D differences tensor.
    distances = cdist(pf, gf, metric='sqeuclidean')
    nearest = np.argmin(distances, axis=1)
    # Rows close enough to change a tie at the source dtype precision are
    # decided through the original arithmetic and gallery order.
    best_two = np.partition(distances, 1, axis=1)[:, :2]
    tolerance = 4 * gf.shape[1] * np.finfo(gf.dtype).eps * np.maximum(1, best_two[:, 1])
    for j in np.flatnonzero(best_two[:, 1] - best_two[:, 0] <= tolerance):
        nearest[j] = np.argmin(descrittori.dist_euclidea(gf, pf[j]))
    pred = labels[gallery][nearest]
    n = min(10, len(pf))
    np.testing.assert_array_equal(pred[:n], predici(gf, labels[gallery], pf[:n], descrittori.dist_euclidea))
    return pred


def main():
    data = fetch_lfw_people(min_faces_per_person=20, resize=0.4, download_if_missing=False)
    labels = data.target
    ids = np.arange(len(labels))
    (gallery, _), (test, _) = _dividi(ids, labels, 0.2, 0)
    (dev_gallery, _), (dev_probe, _) = _dividi(gallery, labels[gallery], 0.2, 1)
    assert len(gallery) == 2421 and len(test) == 602
    assert set(dev_gallery) | set(dev_probe) == set(gallery)
    assert len(set(dev_gallery) | set(dev_probe) | set(test)) == len(ids)
    digests = [hashlib.sha256(img.tobytes()).hexdigest() for img in data.images]
    assert len(set(digests)) == len(ids)
    split = []
    for name, indices in [('gallery_dev', dev_gallery), ('probe_dev', dev_probe), ('probe_test', test)]:
        assert len(set(labels[indices])) == 62
        for i in indices:
            split.append(dict(index=int(i), label=int(labels[i]), split=name, pixel_sha256=digests[i]))
    csv_file('split.csv', split)
    print('split', len(dev_gallery), len(dev_probe), len(test), flush=True)
    configurations = {'LBP': CONFIG_LBP, 'HOG': CONFIG_HOG}
    grid = []
    # Compute features only on the original gallery while choosing parameters.
    relative = {int(idx): r for r, idx in enumerate(gallery)}
    dgal = [relative[int(i)] for i in dev_gallery]
    dprobe = [relative[int(i)] for i in dev_probe]
    for method, params in configurations.items():
        for i, par in enumerate(params):
            feats = describe(method, data.images[gallery], par)
            for metric in (['euclidean', 'chi2'] if method == 'LBP' else ['euclidean']):
                pred = predict(feats, dgal, dprobe, labels[gallery], metric)
                grid.append(dict(method=method, metric=metric, index=i, parameters=json.dumps(par),
                                 dim=feats.shape[1], correct=int(np.sum(pred == labels[dev_probe])),
                                 total=len(dev_probe)))
            print('sviluppo',method,i,flush=True)
    csv_file('griglia-sviluppo.csv', grid)
    selected = {}
    for row in grid:
        key = row['method'] + '_' + row['metric']
        rank = (row['correct'], -row['dim'], -row['index'])
        if key not in selected or rank > selected[key][0]:
            selected[key] = (rank, row)
    (OUT/'parametri-selezionati.json').write_text(json.dumps({k: v[1] for k,v in selected.items()}, indent=2)+'\n')
    results = {}
    for key, (_, row) in selected.items():
        par = configurations[row['method']][row['index']]
        features = describe(row['method'], data.images, par)
        results[key] = predict(features, gallery, test, labels, row['metric'])
    pca = PCA(n_components=150, random_state=0).fit(data.data[gallery])
    # Two transforms as in accuratezza.py.
    results['PCA_euclidean'] = predici(pca.transform(data.data[gallery]), labels[gallery],
                                       pca.transform(data.data[test]), descrittori.dist_euclidea)
    csv_file('test-appaiato.csv', [dict(index=int(idx), label=int(labels[idx]),
             **{k:int(pred[j]) for k,pred in results.items()}) for j,idx in enumerate(test)])
    summary = {k:dict(correct=int(np.sum(pred==labels[test])),total=len(test)) for k,pred in results.items()}
    (OUT/'risultati.json').write_text(json.dumps(summary,indent=2)+'\n')
    inputs=[ORIGINAL/x for x in ('accuratezza.py','ricerca_parametri.py','descrittori.py','results/ricerca_lfw.csv')]
    inputs.append(ROOT/'core/dataset.py')
    provenance=dict(python=platform.python_version(),numpy=np.__version__,scipy=scipy.__version__,
                    sklearn=sklearn.__version__,skimage=skimage.__version__,
                    pixels_sha256=hashlib.sha256(data.images.tobytes()).hexdigest(),
                    source_sha256={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs})
    (OUT/'provenienza.json').write_text(json.dumps(provenance,indent=2)+'\n')
    print(summary,flush=True)


if __name__ == '__main__':
    warnings.filterwarnings('ignore',message='Applying `local_binary_pattern` to floating-point images')
    main()
