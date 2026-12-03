"""Confronto VGGFace2: trattamenti comuni sui medesimi file e nessuna ricerca di parametri."""
import csv
import hashlib
import json
import os
os.environ.update(OPENBLAS_NUM_THREADS='4', OMP_NUM_THREADS='4', VECLIB_MAXIMUM_THREADS='4')
from pathlib import Path
import sys
import warnings
import numpy as np
import onnxruntime as ort
from insightface.model_zoo.model_zoo import ModelRouter
from insightface.utils import face_align
from skimage.color import rgb2gray
from skimage.io import imread
from skimage.transform import resize
from sklearn.decomposition import PCA
from scipy.spatial.distance import cdist
from threadpoolctl import threadpool_limits

here=Path(__file__).resolve().parent
root=here.parents[3]
sys.path.insert(0,str(root/'benchmark'))
import identificazione_1n as original
dataset=original.dataset
tmp=root/'tmp/allineamento-vgg-20261126'
tmp.mkdir(mode=0o700,exist_ok=True)
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def write(name,obj):
    (here/name).write_text(json.dumps(obj,indent=2)+'\n')
def cohort():
    directories=sorted(d for d in (dataset._RADICE/'vggface2/test').iterdir() if d.is_dir())
    rng=np.random.RandomState(0)
    chosen=[directories[i] for i in sorted(rng.choice(len(directories),100,replace=False))]
    paths=[]
    labels=[]
    for i,person in enumerate(chosen):
        images=sorted(p for p in person.iterdir() if p.suffix.lower() in ('.jpg','.jpeg','.png','.bmp'))
        if len(images)>20:
            images=[images[j] for j in sorted(rng.choice(len(images),20,replace=False))]
        assert len(images)==20
        paths.extend(images)
        labels.extend([i]*len(images))
    return paths,np.array(labels)
def model(name):
    path=Path.home()/'.insightface/models/buffalo_s'/name
    options=ort.SessionOptions()
    options.intra_op_num_threads=4
    options.inter_op_num_threads=1
    return ModelRouter(str(path)).get_model(providers=['CPUExecutionProvider'],sess_options=options)
paths,y=cohort()
split=dataset.split_openset(np.arange(len(y)),y,.5,.5,0)
g,n,u=[split[k][0] for k in ['galleria','probe_noti','probe_ignoti']]
assert [len(g),len(n),len(u)]==[500,500,1000]
manifest=[dict(file=str(p.relative_to(dataset._RADICE)),sha256=sha(p),group=group) for group,idx in zip(('gallery','known','unknown'),(g,n,u)) for j in idx for p in [paths[j]]]
assert len({r['sha256'] for r in manifest})==len(manifest)
write('manifest.json',manifest)
write('protocollo.json',dict(benchmark=sha(root/'benchmark/identificazione_1n.py'),loader=sha(root/'core/dataset.py'),descriptor_source=sha(root/'experiments/07_descrittori_locali/descrittori.py'),embeddings=sha(root/'experiments/08_cnn/embedding.py'),models={k:sha(Path.home()/'.insightface/models/buffalo_s'/k) for k in ['det_500m.onnx','w600k_mbf.onnx']},conditions=['full original including resize fallback on no-face','detected only, identical masks for gallery and all probes, reduced gallery for every method'],descriptors=['original PCA 150 train only on current gallery','original HOG defaults','original LBP defaults','original MobileFaceNet weights'],threshold='quantile 0.01 of minimum distances of the same unknown probes for every method; exploratory, no retuning of descriptor parameters',split_seed=0))
ort.set_default_logger_severity(3)
det=model('det_500m.onnx')
det.prepare(ctx_id=-1,input_size=(160,160),det_thresh=.5)
rec=model('w600k_mbf.onnx')
rec.prepare(ctx_id=-1)
original.embedding_cnn._cache['mobilefacenet']=rec
cache=tmp/'inputs.npz'
if not cache.exists():
    raw=np.empty((len(y),112,112),float)
    crops=np.empty((len(y),112,112,3),np.uint8)
    detected=np.zeros(len(y),bool)
    for i,p in enumerate(paths):
        rgb=imread(p)[...,:3]
        scaled=resize(rgb,(112,112),anti_aliasing=True)
        raw[i]=rgb2gray(scaled)
        bgr=rgb[...,::-1]
        boxes,points=det.detect(bgr)
        detected[i]=len(boxes)>0
        crops[i]=face_align.norm_crop(bgr,points[0])[...,::-1] if detected[i] else (scaled*255).astype(np.uint8)
        if (i+1)%250==0: print('images',i+1,flush=True)
    np.savez(cache,raw=raw,crops=crops,detected=detected,manifest=sha(here/'manifest.json'))
with np.load(cache) as c:
    assert str(c['manifest'])==sha(here/'manifest.json')
    raw,crops,detected=c['raw'],c['crops'],c['detected']
aligned=rgb2gray(crops)
features={}
with warnings.catch_warnings():
    warnings.simplefilter('ignore',UserWarning)
    for prep,x in [('resize',raw),('aligned',aligned)]:
        for name,fn in [('LBP',original.d.lbp),('HOG',original.d.hog_feat)]:
            print('features',prep,name,flush=True)
            features[prep,name]=fn(x)
print('features MobileFaceNet',flush=True)
features['aligned','MobileFaceNet']=original.embedding_cnn.embedding(crops,'mobilefacenet')
rows=[]
for pop,inc in [('full',np.ones(len(y),bool)),('detected',detected)]:
    gg,nn,uu=[idx[inc[idx]] for idx in (g,n,u)]
    assert len(np.unique(y[gg]))==50
    for prep,x in [('resize',raw),('aligned',aligned)]:
        for name in ['PCA','LBP','HOG']+(['MobileFaceNet'] if prep=='aligned' else []):
            if name=='PCA':
                xx=x.reshape(len(x),-1)
                with threadpool_limits(4):
                    pca=PCA(n_components=min(150,len(gg)),random_state=0).fit(xx[gg])
                    f=pca.transform(xx)
            else: f=features[prep,name]
            probe=np.r_[nn,uu]
            ds=original.dist_matrix(f[probe],f[gg],chi2=True) if name=='LBP' else cdist(f[probe],f[gg],metric='sqeuclidean')
            gt=np.argmin(ds,axis=1);mins=ds[np.arange(len(probe)),gt]
            correct=y[gg[gt[:len(nn)]]]==y[nn]
            threshold=np.quantile(mins[len(nn):],.01)
            accept=mins<=threshold
            rows.append(dict(pop=pop,prep=prep,method=name,gallery=len(gg),known=len(nn),unknown=len(uu),rank1=int(sum(correct)),dir=int(sum(correct&accept[:len(nn)])),fpir=int(sum(accept[len(nn):])),threshold=float(threshold)))
            print(rows[-1],flush=True)
            write('risultati.json',rows)
