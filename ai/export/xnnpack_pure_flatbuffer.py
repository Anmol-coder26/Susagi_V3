"""Pure-Python FlatBuffer serializer for ExecuTorch 1.5.1 XNNPACK XN01 graphs.

This eliminates the dependency on the external `flatc.exe` binary when running
XNNPACK delegation on Windows hosts where unsigned executable shims are blocked
by Application Control policies, while emitting the exact `XN01` FlatBuffer
binary schema consumed by `libexecutorch.so` (`schema.fbs`).
"""

from __future__ import annotations

import math
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import flatbuffers
from flatbuffers import encode as fb_encode
from flatbuffers import number_types as fb_num
from flatbuffers import packer as fb_packer

from executorch.backends.xnnpack.serialization import xnnpack_graph_schema as xs


FILE_IDENTIFIER = b"XN01"


def _u32(val: int) -> int:
    return int(val) & 0xFFFFFFFF


def _u64(val: int) -> int:
    return int(val) & 0xFFFFFFFFFFFFFFFF


def _as_float(val: Any) -> float:
    if isinstance(val, str):
        lower = val.strip().lower()
        if lower in ("-inf", "-infinity"):
            return float("-inf")
        if lower in ("inf", "+inf", "infinity"):
            return float("inf")
        if lower == "nan":
            return float("nan")
    return float(val)


def _build_uint32_vector(builder: flatbuffers.Builder, values: Iterable[int]) -> int:
    items = [_u32(v) for v in values]
    builder.StartVector(4, len(items), 4)
    for v in reversed(items):
        builder.PrependUint32(v)
    return builder.EndVector()


def _build_uint16_vector(builder: flatbuffers.Builder, values: Iterable[int]) -> int:
    items = [int(v) & 0xFFFF for v in values]
    builder.StartVector(2, len(items), 2)
    for v in reversed(items):
        builder.PrependUint16(v)
    return builder.EndVector()


def _build_float32_vector(builder: flatbuffers.Builder, values: Iterable[Any]) -> int:
    items = [_as_float(v) for v in values]
    builder.StartVector(4, len(items), 4)
    for v in reversed(items):
        builder.PrependFloat32(v)
    return builder.EndVector()


def _build_uoffset_vector(builder: flatbuffers.Builder, offsets: List[int]) -> int:
    builder.StartVector(4, len(offsets), 4)
    for off in reversed(offsets):
        builder.PrependUOffsetTRelative(off)
    return builder.EndVector()


# --- XNNQuantParams union (schema.fbs:44-79) ---
# 1: PerChannelQuant, 2: PerTensorQuant, 3: PerTokenDynamicQuant, 4: PerChannelGroupQuant


def _build_per_channel_quant(builder: flatbuffers.Builder, q: xs.PerChannelQuant) -> Tuple[int, int]:
    scale_vec = _build_float32_vector(builder, q.scale) if q.scale is not None else 0
    builder.StartObject(4)
    if scale_vec:
        builder.PrependUOffsetTRelativeSlot(0, scale_vec, 0)
    builder.PrependInt32Slot(1, int(q.channel_dim), 0)
    builder.PrependUint32Slot(2, _u32(q.scale_buffer_idx), 0)
    builder.PrependUint32Slot(3, _u32(q.num_scales), 0)
    return 1, builder.EndObject()


def _build_per_tensor_quant(builder: flatbuffers.Builder, q: xs.PerTensorQuant) -> Tuple[int, int]:
    builder.StartObject(2)
    builder.PrependFloat32Slot(0, _as_float(q.scale), 0.0)
    builder.PrependInt32Slot(1, int(q.zero_point), 0)
    return 2, builder.EndObject()


def _build_per_token_dynamic_quant(
    builder: flatbuffers.Builder, q: xs.PerTokenDynamicQuant
) -> Tuple[int, int]:
    builder.StartObject(1)
    builder.PrependInt32Slot(0, int(q.num_nonbatch_dims), 0)
    return 3, builder.EndObject()


def _build_per_channel_group_quant(
    builder: flatbuffers.Builder, q: xs.PerChannelGroupQuant
) -> Tuple[int, int]:
    scale_vec = _build_float32_vector(builder, q.scale) if q.scale is not None else 0
    scale_bf16_vec = (
        _build_uint16_vector(builder, q.scale_bf16) if q.scale_bf16 is not None else 0
    )
    builder.StartObject(6)
    if scale_vec:
        builder.PrependUOffsetTRelativeSlot(0, scale_vec, 0)
    builder.PrependInt32Slot(1, int(q.channel_dim), 0)
    builder.PrependInt32Slot(2, int(q.group_size), 0)
    if scale_bf16_vec:
        builder.PrependUOffsetTRelativeSlot(3, scale_bf16_vec, 0)
    builder.PrependUint32Slot(4, _u32(q.scale_buffer_idx), 0)
    builder.PrependUint32Slot(5, _u32(q.num_scales), 0)
    return 4, builder.EndObject()


def _build_quant_params(builder: flatbuffers.Builder, qp: xs.XNNQuantParams) -> Tuple[int, int]:
    if isinstance(qp, xs.PerChannelQuant):
        return _build_per_channel_quant(builder, qp)
    if isinstance(qp, xs.PerTensorQuant):
        return _build_per_tensor_quant(builder, qp)
    if isinstance(qp, xs.PerTokenDynamicQuant):
        return _build_per_token_dynamic_quant(builder, qp)
    if isinstance(qp, xs.PerChannelGroupQuant):
        return _build_per_channel_group_quant(builder, qp)
    raise TypeError(f"Unsupported XNNQuantParams type: {type(qp).__name__}")


# --- XValue / XValueUnion (schema.fbs:81-108, 160-179) ---


def _build_xnn_tensor_value(builder: flatbuffers.Builder, tv: xs.XNNTensorValue) -> int:
    dims_vec = _build_uint32_vector(builder, tv.dims) if tv.dims is not None else 0
    builder.StartObject(7)
    builder.PrependInt16Slot(0, int(tv.datatype), 0)
    builder.PrependUint32Slot(1, _u32(tv.num_dims), 0)
    if dims_vec:
        builder.PrependUOffsetTRelativeSlot(2, dims_vec, 0)
    builder.PrependUint32Slot(3, _u32(tv.constant_buffer_idx), 0)
    builder.PrependUint32Slot(4, _u32(tv.external_id), 0)
    builder.PrependUint32Slot(5, _u32(tv.flags), 0)
    builder.PrependUint32Slot(6, _u32(tv.id_out), 0)
    return builder.EndObject()


def _build_xnn_quantized_tensor_value(
    builder: flatbuffers.Builder, qtv: xs.XNNQuantizedTensorValue
) -> int:
    tv_off = _build_xnn_tensor_value(builder, qtv.tensor_value)
    qp_type, qp_off = _build_quant_params(builder, qtv.quant_params)
    builder.StartObject(3)
    builder.PrependUOffsetTRelativeSlot(0, tv_off, 0)
    builder.PrependUint8Slot(1, qp_type, 0)
    builder.PrependUOffsetTRelativeSlot(2, qp_off, 0)
    return builder.EndObject()


def _build_xvalue(builder: flatbuffers.Builder, xv: xs.XValue) -> int:
    u = xv.xvalue_union
    if isinstance(u, xs.XNNTensorValue):
        u_type, u_off = 1, _build_xnn_tensor_value(builder, u)
    elif isinstance(u, xs.XNNQuantizedTensorValue):
        u_type, u_off = 2, _build_xnn_quantized_tensor_value(builder, u)
    else:
        raise TypeError(f"Unsupported XValueUnion type: {type(u).__name__}")
    builder.StartObject(2)
    builder.PrependUint8Slot(0, u_type, 0)
    builder.PrependUOffsetTRelativeSlot(1, u_off, 0)
    return builder.EndObject()


# --- XNodeUnion table builders (schema.fbs:181-334) ---


def _build_node_1x1(builder: flatbuffers.Builder, n: xs.XNNNode1x1) -> int:
    builder.StartObject(3)
    builder.PrependUint32Slot(0, _u32(n.input_id), 0)
    builder.PrependUint32Slot(1, _u32(n.output_id), 0)
    builder.PrependUint32Slot(2, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_2x1(builder: flatbuffers.Builder, n: xs.XNNNode2x1) -> int:
    builder.StartObject(4)
    builder.PrependUint32Slot(0, _u32(n.input1_id), 0)
    builder.PrependUint32Slot(1, _u32(n.input2_id), 0)
    builder.PrependUint32Slot(2, _u32(n.output_id), 0)
    builder.PrependUint32Slot(3, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_cat(builder: flatbuffers.Builder, n: xs.XNNCat) -> int:
    builder.StartObject(8)
    builder.PrependUint32Slot(0, _u32(n.axis), 0)
    builder.PrependUint32Slot(1, _u32(n.input1_id), 0)
    builder.PrependUint32Slot(2, _u32(n.input2_id), 0)
    builder.PrependUint32Slot(3, _u32(n.input3_id), 0)
    builder.PrependUint32Slot(4, _u32(n.input4_id), 0)
    builder.PrependUint32Slot(5, _u32(n.output_id), 0)
    builder.PrependUint32Slot(6, _u32(n.flags), 0)
    builder.PrependUint32Slot(7, _u32(n.input5_id), 0)
    return builder.EndObject()


def _build_node_conv(builder: flatbuffers.Builder, n: xs.XNNNodeConv) -> int:
    builder.StartObject(20)
    builder.PrependUint32Slot(0, _u32(n.padding_top), 0)
    builder.PrependUint32Slot(1, _u32(n.padding_right), 0)
    builder.PrependUint32Slot(2, _u32(n.padding_bottom), 0)
    builder.PrependUint32Slot(3, _u32(n.padding_left), 0)
    builder.PrependUint32Slot(4, _u32(n.kernel_height), 0)
    builder.PrependUint32Slot(5, _u32(n.kernel_width), 0)
    builder.PrependUint32Slot(6, _u32(n.subsampling_height), 0)
    builder.PrependUint32Slot(7, _u32(n.subsampling_width), 0)
    builder.PrependUint32Slot(8, _u32(n.dilation_height), 0)
    builder.PrependUint32Slot(9, _u32(n.dilation_width), 0)
    builder.PrependUint32Slot(10, _u32(n.group_input_channels), 0)
    builder.PrependUint32Slot(11, _u32(n.group_output_channels), 0)
    builder.PrependUint32Slot(12, _u32(n.groups), 0)
    builder.PrependUint32Slot(13, _u32(n.adjustment_height), 0)
    builder.PrependUint32Slot(14, _u32(n.adjustment_width), 0)
    builder.PrependUint32Slot(15, _u32(n.input1_id), 0)
    builder.PrependUint32Slot(16, _u32(n.filter_id), 0)
    builder.PrependUint32Slot(17, _u32(n.bias_id), 0)
    builder.PrependUint32Slot(18, _u32(n.output_id), 0)
    builder.PrependUint32Slot(19, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_pooling_2d(builder: flatbuffers.Builder, n: xs.XNNPooling2D) -> int:
    builder.StartObject(13)
    builder.PrependUint32Slot(0, _u32(n.padding_top), 0)
    builder.PrependUint32Slot(1, _u32(n.padding_right), 0)
    builder.PrependUint32Slot(2, _u32(n.padding_bottom), 0)
    builder.PrependUint32Slot(3, _u32(n.padding_left), 0)
    builder.PrependUint32Slot(4, _u32(n.pooling_height), 0)
    builder.PrependUint32Slot(5, _u32(n.pooling_width), 0)
    builder.PrependUint32Slot(6, _u32(n.stride_height), 0)
    builder.PrependUint32Slot(7, _u32(n.stride_width), 0)
    builder.PrependUint32Slot(8, _u32(n.dilation_height), 0)
    builder.PrependUint32Slot(9, _u32(n.dilation_width), 0)
    builder.PrependUint32Slot(10, _u32(n.input_id), 0)
    builder.PrependUint32Slot(11, _u32(n.output_id), 0)
    builder.PrependUint32Slot(12, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_elu(builder: flatbuffers.Builder, n: xs.XNNELU) -> int:
    builder.StartObject(4)
    builder.PrependFloat32Slot(0, _as_float(n.alpha), 0.0)
    builder.PrependUint32Slot(1, _u32(n.input_id), 0)
    builder.PrependUint32Slot(2, _u32(n.output_id), 0)
    builder.PrependUint32Slot(3, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_fully_connected(builder: flatbuffers.Builder, n: xs.XNNFullyConnected) -> int:
    builder.StartObject(5)
    builder.PrependUint32Slot(0, _u32(n.input1_id), 0)
    builder.PrependUint32Slot(1, _u32(n.filter_id), 0)
    builder.PrependUint32Slot(2, _u32(n.bias_id), 0)
    builder.PrependUint32Slot(3, _u32(n.output_id), 0)
    builder.PrependUint32Slot(4, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_static_transpose(builder: flatbuffers.Builder, n: xs.XNNStaticTranspose) -> int:
    perm_vec = _build_uint32_vector(builder, n.perm) if n.perm is not None else 0
    builder.StartObject(5)
    builder.PrependUint32Slot(0, _u32(n.num_dims), 0)
    if perm_vec:
        builder.PrependUOffsetTRelativeSlot(1, perm_vec, 0)
    builder.PrependUint32Slot(2, _u32(n.input_id), 0)
    builder.PrependUint32Slot(3, _u32(n.output_id), 0)
    builder.PrependUint32Slot(4, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_resize_bilinear(
    builder: flatbuffers.Builder, n: xs.XNNStaticResizeBilinear2D
) -> int:
    builder.StartObject(5)
    builder.PrependUint32Slot(0, _u32(n.new_height), 0)
    builder.PrependUint32Slot(1, _u32(n.new_width), 0)
    builder.PrependUint32Slot(2, _u32(n.input_id), 0)
    builder.PrependUint32Slot(3, _u32(n.output_id), 0)
    builder.PrependUint32Slot(4, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_constant_pad(builder: flatbuffers.Builder, n: xs.XNNStaticConstantPad) -> int:
    pre_vec = _build_uint32_vector(builder, n.pre_paddings) if n.pre_paddings is not None else 0
    post_vec = (
        _build_uint32_vector(builder, n.post_paddings) if n.post_paddings is not None else 0
    )
    builder.StartObject(6)
    if pre_vec:
        builder.PrependUOffsetTRelativeSlot(0, pre_vec, 0)
    if post_vec:
        builder.PrependUOffsetTRelativeSlot(1, post_vec, 0)
    builder.PrependFloat32Slot(2, _as_float(n.padding_value), 0.0)
    builder.PrependUint32Slot(3, _u32(n.input_id), 0)
    builder.PrependUint32Slot(4, _u32(n.output_id), 0)
    builder.PrependUint32Slot(5, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_static_reshape(builder: flatbuffers.Builder, n: xs.XNNStaticReshape) -> int:
    shape_vec = _build_uint32_vector(builder, n.new_shape) if n.new_shape is not None else 0
    builder.StartObject(5)
    builder.PrependUint32Slot(0, _u32(n.num_dims), 0)
    if shape_vec:
        builder.PrependUOffsetTRelativeSlot(1, shape_vec, 0)
    builder.PrependUint32Slot(2, _u32(n.input_id), 0)
    builder.PrependUint32Slot(3, _u32(n.output_id), 0)
    builder.PrependUint32Slot(4, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_static_slice(builder: flatbuffers.Builder, n: xs.XNNStaticSlice) -> int:
    off_vec = _build_uint32_vector(builder, n.offsets) if n.offsets is not None else 0
    size_vec = _build_uint32_vector(builder, n.sizes) if n.sizes is not None else 0
    builder.StartObject(6)
    builder.PrependUint32Slot(0, _u32(n.num_dims), 0)
    if off_vec:
        builder.PrependUOffsetTRelativeSlot(1, off_vec, 0)
    if size_vec:
        builder.PrependUOffsetTRelativeSlot(2, size_vec, 0)
    builder.PrependUint32Slot(3, _u32(n.input_id), 0)
    builder.PrependUint32Slot(4, _u32(n.output_id), 0)
    builder.PrependUint32Slot(5, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_sdpa(
    builder: flatbuffers.Builder, n: xs.XNNScaledDotProductAttention
) -> int:
    builder.StartObject(7)
    builder.PrependUint32Slot(0, _u32(n.query_id), 0)
    builder.PrependUint32Slot(1, _u32(n.key_id), 0)
    builder.PrependUint32Slot(2, _u32(n.value_id), 0)
    builder.PrependUint32Slot(3, _u32(n.scale_id), 0)
    builder.PrependUint32Slot(4, _u32(n.mask_id), 0)
    builder.PrependUint32Slot(5, _u32(n.output_id), 0)
    builder.PrependUint32Slot(6, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_argmax_pooling(builder: flatbuffers.Builder, n: xs.XNNArgMaxPooling2d) -> int:
    builder.StartObject(10)
    builder.PrependUint32Slot(0, _u32(n.padding_top), 0)
    builder.PrependUint32Slot(1, _u32(n.padding_right), 0)
    builder.PrependUint32Slot(2, _u32(n.padding_bottom), 0)
    builder.PrependUint32Slot(3, _u32(n.padding_left), 0)
    builder.PrependUint32Slot(4, _u32(n.pooling_height), 0)
    builder.PrependUint32Slot(5, _u32(n.pooling_width), 0)
    builder.PrependUint32Slot(6, _u32(n.input_id), 0)
    builder.PrependUint32Slot(7, _u32(n.output_value_id), 0)
    builder.PrependUint32Slot(8, _u32(n.output_index_id), 0)
    builder.PrependUint32Slot(9, _u32(n.flags), 0)
    return builder.EndObject()


def _build_node_leaky_relu(builder: flatbuffers.Builder, n: xs.XNNLeakyReLU) -> int:
    builder.StartObject(4)
    builder.PrependFloat32Slot(0, _as_float(n.negative_slope), 0.0)
    builder.PrependUint32Slot(1, _u32(n.input_id), 0)
    builder.PrependUint32Slot(2, _u32(n.output_id), 0)
    builder.PrependUint32Slot(3, _u32(n.flags), 0)
    return builder.EndObject()


# Exact 1-based union tags matching schema.fbs lines 110-158.
_XNODE_DISPATCH: Dict[type, Tuple[int, Callable[[flatbuffers.Builder, Any], int]]] = {
    xs.XNNAdd: (1, _build_node_2x1),
    xs.XNNFullyConnected: (2, _build_node_fully_connected),
    xs.XNNSoftmax: (3, _build_node_1x1),
    xs.XNNSigmoid: (4, _build_node_1x1),
    xs.XNNStaticTranspose: (5, _build_node_static_transpose),
    xs.XNNClamp: (6, _build_node_1x1),
    xs.XNNConv2d: (7, _build_node_conv),
    xs.XNNDiv: (8, _build_node_2x1),
    xs.XNNStaticResizeBilinear2D: (9, _build_node_resize_bilinear),
    xs.XNNStaticConstantPad: (10, _build_node_constant_pad),
    xs.XNNAvgPooling2d: (11, _build_node_pooling_2d),
    xs.XNNMinimum: (12, _build_node_2x1),
    xs.XNNDepthwiseConv2d: (13, _build_node_conv),
    xs.XNNMaxPooling2d: (14, _build_node_pooling_2d),
    xs.XNNMultiply: (15, _build_node_2x1),
    xs.XNNSubtract: (16, _build_node_2x1),
    xs.XNNFloor: (17, _build_node_1x1),
    xs.XNNConvert: (18, _build_node_1x1),
    xs.XNNGlobalAvgPooling2d: (19, _build_node_1x1),
    xs.XNNStaticReshape: (20, _build_node_static_reshape),
    xs.XNNArgMaxPooling2d: (21, _build_node_argmax_pooling),
    xs.XNNSquareRoot: (22, _build_node_1x1),
    xs.XNNCeiling: (23, _build_node_1x1),
    xs.XNNHardswish: (24, _build_node_1x1),
    xs.XNNLeakyReLU: (25, _build_node_leaky_relu),
    xs.XNNMaximum: (26, _build_node_2x1),
    xs.XNNNegate: (27, _build_node_1x1),
    xs.XNNSquare: (28, _build_node_1x1),
    xs.XNNELU: (29, _build_node_elu),
    xs.XNNAbs: (30, _build_node_1x1),
    xs.XNNPReLU: (31, _build_node_2x1),
    xs.XNNConcatenate2: (32, _build_node_cat),
    xs.XNNConcatenate3: (33, _build_node_cat),
    xs.XNNConcatenate4: (34, _build_node_cat),
    xs.XNNStaticSlice: (35, _build_node_static_slice),
    xs.XNNScaledDotProductAttention: (36, _build_node_sdpa),
    xs.XNNBatchMatrixMultiply: (37, _build_node_2x1),
    xs.XNNConcatenate5: (38, _build_node_cat),
    xs.XNNConvTranspose2d: (39, _build_node_conv),
    xs.XNNReciprocalSquareRoot: (40, _build_node_1x1),
    xs.XNNLog: (41, _build_node_1x1),
    xs.XNNGelu: (42, _build_node_1x1),
    xs.XNNTanh: (43, _build_node_1x1),
    xs.XNNExp: (44, _build_node_1x1),
    xs.XNNSin: (45, _build_node_1x1),
    xs.XNNCopy: (46, _build_node_1x1),
    xs.XNNCos: (47, _build_node_1x1),
}


def _build_output_min_max(builder: flatbuffers.Builder, omm: xs.OutputMinMax) -> int:
    builder.StartObject(2)
    builder.PrependFloat32Slot(0, _as_float(omm.output_min), 0.0)
    builder.PrependFloat32Slot(1, _as_float(omm.output_max), 0.0)
    return builder.EndObject()


def _build_xnode(builder: flatbuffers.Builder, node: xs.XNode) -> int:
    entry = _XNODE_DISPATCH.get(type(node.xnode_union))
    if entry is None:
        raise TypeError(f"Unsupported XNodeUnion type: {type(node.xnode_union).__name__}")
    u_type, fn = entry
    u_off = fn(builder, node.xnode_union)
    omm_off = _build_output_min_max(builder, node.output_min_max) if node.output_min_max else 0
    builder.StartObject(4)
    builder.PrependUint8Slot(0, u_type, 0)
    builder.PrependUOffsetTRelativeSlot(1, u_off, 0)
    builder.PrependUint32Slot(2, _u32(node.debug_handle), 0)
    if omm_off:
        builder.PrependUOffsetTRelativeSlot(3, omm_off, 0)
    return builder.EndObject()


def _build_constant_data_offset(builder: flatbuffers.Builder, cdo: xs.ConstantDataOffset) -> int:
    key_off = builder.CreateString(cdo.named_key) if cdo.named_key is not None else 0
    builder.StartObject(3)
    builder.PrependUint64Slot(0, _u64(cdo.offset), 0)
    builder.PrependUint64Slot(1, _u64(cdo.size), 0)
    if key_off:
        builder.PrependUOffsetTRelativeSlot(2, key_off, 0)
    return builder.EndObject()


def pure_python_convert_to_flatbuffer(xnnpack_graph: xs.XNNGraph) -> bytes:
    """Serialize an XNNGraph dataclass directly into XN01 FlatBuffer bytes."""
    from executorch.backends.xnnpack.serialization import xnnpack_graph_serialize as xgs

    xgs.sanity_check_xnngraph_dataclass(xnnpack_graph)
    builder = flatbuffers.Builder(4096)

    version_off = builder.CreateString(xnnpack_graph.version or "0")
    xnode_offs = [_build_xnode(builder, n) for n in xnnpack_graph.xnodes]
    xnodes_vec = _build_uoffset_vector(builder, xnode_offs)
    xvalue_offs = [_build_xvalue(builder, v) for v in xnnpack_graph.xvalues]
    xvalues_vec = _build_uoffset_vector(builder, xvalue_offs)
    input_ids_vec = _build_uint32_vector(builder, xnnpack_graph.input_ids)
    output_ids_vec = _build_uint32_vector(builder, xnnpack_graph.output_ids)
    const_offs = [_build_constant_data_offset(builder, c) for c in xnnpack_graph.constant_data]
    const_vec = _build_uoffset_vector(builder, const_offs)

    builder.StartObject(9)
    builder.PrependUOffsetTRelativeSlot(0, version_off, 0)
    builder.PrependUOffsetTRelativeSlot(1, xnodes_vec, 0)
    builder.PrependUOffsetTRelativeSlot(2, xvalues_vec, 0)
    builder.PrependUint32Slot(3, _u32(xnnpack_graph.num_externs), 0)
    builder.PrependUOffsetTRelativeSlot(4, input_ids_vec, 0)
    builder.PrependUOffsetTRelativeSlot(5, output_ids_vec, 0)
    # slots 6 (constant_buffer) and 7 (mem_buffer_sizes) are deprecated and omitted
    builder.PrependUOffsetTRelativeSlot(8, const_vec, 0)
    root = builder.EndObject()

    builder.Finish(root, file_identifier=FILE_IDENTIFIER)
    return bytes(builder.Output())


def inspect_xn01_flatbuffer(buf: bytes) -> Dict[str, Any]:
    """Read back an XN01 FlatBuffer payload via FlatBuffers Table to verify structural validity."""
    has_ident = flatbuffers.util.BufferHasIdentifier(buf, 0, FILE_IDENTIFIER, size_prefixed=False)
    root_pos = fb_encode.Get(fb_packer.uoffset, buf, 0)
    root = flatbuffers.table.Table(buf, root_pos)

    def _str_field(tbl: flatbuffers.table.Table, voff: int) -> Optional[str]:
        o = tbl.Offset(voff)
        if not o:
            return None
        s = tbl.String(o + tbl.Pos)
        return s.decode("utf-8") if isinstance(s, (bytes, bytearray)) else s

    def _u32_field(tbl: flatbuffers.table.Table, voff: int, default: int = 0) -> int:
        o = tbl.Offset(voff)
        return int(tbl.Get(fb_num.Uint32Flags, o + tbl.Pos)) if o else default

    def _u64_field(tbl: flatbuffers.table.Table, voff: int, default: int = 0) -> int:
        o = tbl.Offset(voff)
        return int(tbl.Get(fb_num.Uint64Flags, o + tbl.Pos)) if o else default

    def _vec_len(tbl: flatbuffers.table.Table, voff: int) -> int:
        o = tbl.Offset(voff)
        return int(tbl.VectorLen(o)) if o else 0

    version = _str_field(root, 4)
    xnodes_len = _vec_len(root, 6)
    xvalues_len = _vec_len(root, 8)
    num_externs = _u32_field(root, 10)
    inputs_len = _vec_len(root, 12)
    outputs_len = _vec_len(root, 14)
    consts_len = _vec_len(root, 20)

    node_tags: List[int] = []
    o_nodes = root.Offset(6)
    if o_nodes:
        vec_base = root.Vector(o_nodes)
        for idx in range(xnodes_len):
            elem_pos = root.Indirect(vec_base + idx * 4)
            nt = flatbuffers.table.Table(buf, elem_pos)
            o_ut = nt.Offset(4)
            ut = int(nt.Get(fb_num.Uint8Flags, o_ut + nt.Pos)) if o_ut else 0
            node_tags.append(ut)

    const_samples: List[Dict[str, Any]] = []
    o_consts = root.Offset(20)
    if o_consts:
        vec_base = root.Vector(o_consts)
        for idx in range(min(3, consts_len)):
            elem_pos = root.Indirect(vec_base + idx * 4)
            ct = flatbuffers.table.Table(buf, elem_pos)
            const_samples.append(
                {
                    "offset": _u64_field(ct, 4),
                    "size": _u64_field(ct, 6),
                    "named_key": _str_field(ct, 8),
                }
            )

    return {
        "has_xn01_identifier": bool(has_ident),
        "version": version,
        "xnodes_len": xnodes_len,
        "xvalues_len": xvalues_len,
        "num_externs": num_externs,
        "inputs_len": inputs_len,
        "outputs_len": outputs_len,
        "consts_len": consts_len,
        "node_union_tags": node_tags[:16],
        "const_samples": const_samples,
    }


def patch_xnnpack_serializer() -> None:
    """Monkeypatch ExecuTorch's XNNPACK serializer to use pure-Python XN01 compilation."""
    from executorch.backends.xnnpack.serialization import xnnpack_graph_serialize as xgs

    xgs.convert_to_flatbuffer = pure_python_convert_to_flatbuffer
