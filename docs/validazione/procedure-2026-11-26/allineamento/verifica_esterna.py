"""Una immagine per ogni identità esterna alle 100 del benchmark, a soglie congelate."""
import os
os.environ.update(OPENBLAS_NUM_THREADS='4',OMP_NUM_THREADS='4',VECLIB_MAXIMUM_THREADS='4')
import hashlib
import json
from pathlib import Path
import sys
import warnings
import numpy as np
import onnxruntime as ort
from insightface.model_zoo.model_zoo import ModelRouter
from insightface.utils import face_align
from scipy.spatial.distance import cdist
from scipy.stats import beta
from skimage.color import rgb2gray
from skimage.io import imread
from skimage.transform import resize
from sklearn.decomposition import PCA
from threadpoolctl import threadpool_limits

here=Path(__file__).resolve().parent
root=here.parents[3]
sys.path.insert(0,str(root/'benchmark'))
import identificazione_1n as original
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def frozen(path,obj):
    text=json.dumps(obj,indent=2)+'\n'
    if path.exists(): assert path.read_text()==text,path
    else: path.write_text(text)
dataset=root/'datasets/vggface2/test'
archive=json.loads((here/'manifest.json').read_text())
seen={Path(r['file']).parent.name for r in archive}
hashes={r['sha256'] for r in archive}
assert len(seen)==100 and len(hashes)==2000
enrolled=[r for r in archive if r['group']=='gallery']
assert len(enrolled)==500
thresholds={r['method']:r['threshold'] for r in json.loads((here/'risultati.json').read_text()) if r['pop']=='full' and r['prep']=='aligned'}
assert len(thresholds)==4
selected=[]
directories=sorted(d for d in dataset.iterdir() if d.is_dir() and d.name not in seen)
for folder in directories:
    files=[p for p in folder.iterdir() if p.suffix.lower() in ('.jpg','.jpeg','.png','.bmp')]
    # Fixed salt and relative filename determine the choice, without reading image content.
    def order(p):
        return hashlib.sha256(('tesi-vgg-allineamento-esterno-v1/'+folder.name+'/'+p.name).encode()).hexdigest()
    path=min(files,key=order)
    digest=sha(path)
    assert digest not in hashes
    hashes.add(digest)
    selected.append(dict(file=str(path.relative_to(dataset)),sha256=digest))
assert len(selected)==len(directories)
frozen(here/'esterna-manifest.json',dict(rule='All remaining VGGFace2/test identity directories, one image per identity minimizing SHA256 of UTF8 tesi-vgg-allineamento-esterno-v1/<directory>/<filename>; no replacement on failure; pooled benchmark quantile thresholds retained unchanged.',historical_manifest=sha(here/'manifest.json'),score_receipt=sha(here/'risultati.json'),thresholds=thresholds,images=selected))
print('Frozen identities',len(selected),'thresholds',thresholds,flush=True)
def model(name):
    session=ort.SessionOptions()
    session.intra_op_num_threads=4
    session.inter_op_num_threads=1
    return ModelRouter(str(Path.home()/'.insightface/models/buffalo_s'/name)).get_model(providers=['CPUExecutionProvider'],sess_options=session)
ort.set_default_logger_severity(3)
det=model('det_500m.onnx')
det.prepare(ctx_id=-1,input_size=(160,160),det_thresh=.5)
rec=model('w600k_mbf.onnx')
rec.prepare(ctx_id=-1)
original.embedding_cnn._cache['mobilefacenet']=rec
crops=[]
found=[]
for probe in selected:
    image=imread(dataset/probe['file'])[...,:3]
    bgr=image[...,::-1]
    boxes,landmarks=det.detect(bgr)
    found.append(bool(len(boxes)))
    crops.append(face_align.norm_crop(bgr,landmarks[0])[...,::-1] if len(boxes) else (resize(image,(112,112),anti_aliasing=True)*255).astype(np.uint8))
found=np.array(found)
y=np.repeat(np.arange(100),20)
gg=original.dataset.split_openset(np.arange(2000),y,.5,.5,0)['galleria'][0]
with np.load(root/'tmp/allineamento-vgg-20261126/inputs.npz') as c:
    assert str(c['manifest'])==sha(here/'manifest.json')
    assert np.all(c['detected'][gg])
    images=np.concatenate([c['crops'][gg],np.array(crops)])
gray=rgb2gray(images)
out={}
with warnings.catch_warnings(),threadpool_limits(4):
    warnings.simplefilter('ignore',UserWarning)
    for name in ('PCA','LBP','HOG','MobileFaceNet'):
        if name=='PCA':
            flat=gray.reshape(len(gray),-1)
            pca=PCA(n_components=150,random_state=0).fit(flat[:500])
            f=pca.transform(flat)
        elif name=='LBP': f=original.d.lbp(gray)
        elif name=='HOG': f=original.d.hog_feat(gray)
        else: f=original.embedding_cnn.embedding(images,'mobilefacenet')
        g,p=f[:500],f[500:]
        ds=original.dist_matrix(p,g,chi2=True) if name=='LBP' else cdist(p,g,metric='sqeuclidean')
        # Small floating-point batch effects cannot alter the decision at observed distances.
        mins=ds.min(axis=1)
        accept=mins<=thresholds[name]
        k=int(sum(accept[found])); n=int(sum(found))
        ci=[0 if k==0 else float(beta.ppf(.025,k,n-k+1)),1 if k==n else float(beta.ppf(.975,k+1,n-k))]
        out[name]=dict(threshold=thresholds[name],attempts=len(accept),faces=n,no_face=int(sum(~found)),accepted_detected=k,accepted_with_historical_fallback=int(sum(accept)),conditional_fpir=k/n,exact_ci95=ci,minimum_absolute_distance_to_threshold=float(np.min(np.abs(mins-thresholds[name]))))
        print(name,out[name],flush=True)
(here/'esterna-risultati.json').write_text(json.dumps(out,indent=2)+'\n')
