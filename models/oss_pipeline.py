# Adds pipeline parallelism to mlx-lm's gpt-oss (upstream only has tensor-parallel shard(), and
# gpt-oss's 8 KV heads can't be tensor-split 3 ways), then runs the normal mlx_lm.server.
# Mirrors mlx_lm/models/qwen3_5.py's pipelined forward. Usage (via mlx.launch):
#   python oss_pipeline.py --model mlx-community/gpt-oss-20b-MXFP4-Q4 --pipeline --port 8080
import mlx.core as mx
from mlx_lm.models import gpt_oss
from mlx_lm.models.base import create_attention_mask
from mlx_lm.models.cache import KVCache, RotatingKVCache
from mlx_lm.models.pipeline import PipelineMixin

_Base = gpt_oss.GptOssMoeModel  # keep the original: we replace the module attribute below


class PipelinedGptOssMoeModel(PipelineMixin, _Base):
    def __init__(self, args):
        _Base.__init__(self, args)
        self.pipeline_rank, self.pipeline_size, self.start_idx, self.end_idx = 0, 1, 0, None

    def _local_types(self):
        return self.layer_types[self.start_idx : self.end_idx]

    def pipeline(self, group, split=None):
        super().pipeline(group, split=split)
        lts = self._local_types()
        self.ga_idx = lts.index("full_attention") if "full_attention" in lts else None
        self.swa_idx = lts.index("sliding_attention") if "sliding_attention" in lts else None

    def __call__(self, inputs, cache=None, input_embeddings=None):
        x = input_embeddings if input_embeddings is not None else self.embed_tokens(inputs)
        layers, lts = self.pipeline_layers, self._local_types()
        r, n = self.pipeline_rank, self.pipeline_size
        if cache is None:
            cache = [None] * len(layers)

        full_mask = swa_mask = None
        if self.ga_idx is not None:
            full_mask = create_attention_mask(x, cache[self.ga_idx])
        if self.swa_idx is not None:
            swa_mask = create_attention_mask(x, cache[self.swa_idx], window_size=self.window_size)

        # rank n-1 runs the first layers; each rank receives from r+1 and sends to r-1
        if r < n - 1:
            x = mx.distributed.recv_like(x, r + 1)
        for layer, c, lt in zip(layers, cache, lts):
            x = layer(x, full_mask if lt == "full_attention" else swa_mask, c)
        if r != 0:
            x = mx.distributed.send(x, (r - 1) % n)
            if cache[-1] is not None:
                cache[-1].keys = mx.depends(cache[-1].keys, x)
        if n > 1:  # every rank needs the final hidden state to sample the same token
            x = mx.distributed.all_gather(x)[: x.shape[0]]
        return self.norm(x)


def _make_cache(self):
    m = self.model
    return [
        KVCache() if lt == "full_attention" else RotatingKVCache(max_size=self.args.sliding_window)
        for lt in m.layer_types[m.start_idx : m.end_idx]
    ]


gpt_oss.GptOssMoeModel = PipelinedGptOssMoeModel  # Model.__init__ looks this name up at call time
gpt_oss.Model.make_cache = _make_cache
gpt_oss.Model.layers = property(lambda self: self.model.pipeline_layers)

if __name__ == "__main__":
    from mlx_lm.server import main

    main()
