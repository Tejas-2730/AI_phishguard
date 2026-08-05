"""
PhishGuard – DNN Model Architecture
=====================================
Builds the feed-forward DNN using the Keras Functional API.

Architecture decisions:
  Functional API over Sequential:
    - Makes skip connections and multi-input architectures easy to add later
    - Provides explicit input/output tensor references for SHAP DeepExplainer
    - Model.summary() outputs a complete DAG, useful for paper figures

  He (Kaiming) initialization:
    - Designed for ReLU activations (glorot/Xavier assumes linear activations)
    - Prevents vanishing/exploding gradients in deep ReLU networks
    - Empirically outperforms glorot_uniform on tabular binary classification
      tasks with ReLU (He et al., 2015)

  BatchNormalization before Dropout:
    - BN is applied AFTER activation (Dense → BN → Activation is equivalent
      to Dense(activation) → BN for simple linear layers)
    - Debate exists in the literature; empirically BN-then-Dropout works well
      for tabular data where BN smooths the loss landscape
    - BN training=True during training, training=False during inference
      (automatically handled by model.fit / model.predict)

  L2 regularization:
    - Prevents overfitting on the relatively small tabular feature set
    - L2 and Dropout are complementary regularizers (L2 penalizes large
      weights; Dropout creates ensembles of subnetworks)

  Binary output + sigmoid:
    - Single sigmoid unit outputs P(phishing) ∈ [0, 1]
    - Threshold at 0.5 for binary decision (adjustable in Prediction Service)
    - Compatible with BinaryCrossentropy loss

  Precision/Recall metrics:
    - Added as training metrics so we can monitor precision/recall curves
      on the validation set across epochs without running a separate eval pass
    - AUC(curve='ROC') monitors AUROC; AUC(curve='PR') monitors AUPRC
"""

from __future__ import annotations

import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers, regularizers

from ml.dnn.dnn_config import DNNArchitectureConfig


def build_dnn(config: DNNArchitectureConfig) -> keras.Model:
    """
    Build a configurable feed-forward DNN for binary classification.

    Args:
        config: DNNArchitectureConfig with layer sizes, dropout, etc.

    Returns:
        Compiled Keras Model (not yet trained).

    Network topology for default config (layers=[128, 64, 32]):
        Input(50)
        → Dense(128, he_normal) → BN → ReLU → Dropout(0.3)
        → Dense(64,  he_normal) → BN → ReLU → Dropout(0.3)
        → Dense(32,  he_normal) → ReLU
        → Dense(1,   sigmoid)
    """
    l2 = regularizers.l2(config.kernel_regularizer_l2)

    inputs = keras.Input(shape=(config.input_dim,), name="features")
    x = inputs

    for i, units in enumerate(config.layers):
        is_last_hidden = (i == len(config.layers) - 1)

        x = layers.Dense(
            units,
            kernel_initializer=config.kernel_initializer,
            kernel_regularizer=l2,
            use_bias=not config.use_batch_norm,  # BN subsumes the bias term
            name=f"dense_{i+1}",
        )(x)

        if config.use_batch_norm and not is_last_hidden:
            x = layers.BatchNormalization(name=f"bn_{i+1}")(x)

        x = layers.Activation(config.activation, name=f"act_{i+1}")(x)

        # No Dropout after the last hidden layer to preserve representational
        # capacity before the output (Srivastava et al., 2014)
        if not is_last_hidden:
            x = layers.Dropout(config.dropout_rate, name=f"dropout_{i+1}")(x)

    outputs = layers.Dense(
        1,
        activation=config.output_activation,
        name="output",
    )(x)

    model = keras.Model(inputs=inputs, outputs=outputs, name="PhishGuard_DNN")
    return model


def compile_dnn(
    model: keras.Model,
    learning_rate: float = 1e-3,
    optimizer_name: str = "adam",
    loss: str = "binary_crossentropy",
) -> keras.Model:
    """
    Compile the DNN with optimizer, loss, and metrics.

    Args:
        model:          Uncompiled Keras Model.
        learning_rate:  Initial learning rate (decayed by ReduceLROnPlateau).
        optimizer_name: 'adam' | 'sgd' | 'rmsprop'
        loss:           Loss function name.

    Returns:
        Compiled model (mutates in place, returns for chaining).
    """
    optimizers = {
        "adam":    keras.optimizers.Adam(learning_rate=learning_rate),
        "sgd":     keras.optimizers.SGD(learning_rate=learning_rate, momentum=0.9, nesterov=True),
        "rmsprop": keras.optimizers.RMSprop(learning_rate=learning_rate),
    }
    optimizer = optimizers.get(optimizer_name, optimizers["adam"])

    model.compile(
        optimizer=optimizer,
        loss=loss,
        metrics=[
            "accuracy",
            keras.metrics.Precision(name="precision"),
            keras.metrics.Recall(name="recall"),
            keras.metrics.AUC(name="auc", curve="ROC"),
            keras.metrics.AUC(name="pr_auc", curve="PR"),
        ],
    )
    return model


def build_callbacks(config, run_id: str = "default") -> list:
    """
    Build training callbacks.

    Args:
        config:  DNNConfig (uses training + paths sub-configs).
        run_id:  Unique identifier for this training run (for checkpoint naming).

    Returns:
        List of keras.callbacks.Callback instances.
    """
    import os
    from pathlib import Path

    logs_dir = Path(config.paths.logs_dir) / run_id
    logs_dir.mkdir(parents=True, exist_ok=True)
    model_dir = Path(config.paths.model_dir)
    model_dir.mkdir(parents=True, exist_ok=True)

    tc = config.training

    callbacks = [
        # Stop training when val_auc stops improving
        keras.callbacks.EarlyStopping(
            monitor=tc.early_stopping_monitor,
            patience=tc.early_stopping_patience,
            mode=tc.early_stopping_mode,
            restore_best_weights=True,  # revert to epoch with best val_auc
            verbose=1,
        ),

        # Reduce learning rate when val_auc plateaus
        keras.callbacks.ReduceLROnPlateau(
            monitor=tc.early_stopping_monitor,
            factor=tc.reduce_lr_factor,
            patience=tc.reduce_lr_patience,
            min_lr=tc.reduce_lr_min_lr,
            mode=tc.early_stopping_mode,
            verbose=1,
        ),

        # Save best model checkpoint
        keras.callbacks.ModelCheckpoint(
            filepath=str(model_dir / config.paths.best_model_name),
            monitor=tc.early_stopping_monitor,
            save_best_only=True,
            mode=tc.early_stopping_mode,
            verbose=1,
        ),

        # Log epoch metrics to CSV for research reproducibility
        keras.callbacks.CSVLogger(
            filename=str(logs_dir / "training_log.csv"),
            separator=",",
            append=False,
        ),
    ]
    return callbacks
