import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature

class CryptoApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Aplicación de Criptografía Asimétrica")
        self.root.geometry("800x600")
        
        # Variables para almacenar las claves
        self.private_key = None
        self.public_key = None
        
        # Crear notebook (pestañas)
        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Crear las pestañas
        self.create_keys_tab()
        self.create_encrypt_decrypt_tab()
        self.create_sign_verify_tab()
        
    def create_keys_tab(self):
        """Pestaña para generar y gestionar claves"""
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="Gestión de Claves")
        
        # Frame para generar claves
        gen_frame = ttk.LabelFrame(tab, text="Generar Nuevo Par de Claves", padding=10)
        gen_frame.pack(fill='x', padx=10, pady=10)
        
        ttk.Label(gen_frame, text="Tamaño de clave (bits):").grid(row=0, column=0, sticky='w', pady=5)
        self.key_size_var = tk.StringVar(value="2048")
        key_size_combo = ttk.Combobox(gen_frame, textvariable=self.key_size_var, 
                                      values=["1024", "2048", "4096"], state="readonly", width=10)
        key_size_combo.grid(row=0, column=1, sticky='w', pady=5)
        
        ### Generate_keys automatiza el proceso de generar los números aleatorios
        ### y calcular n módulo usado para formar parte de la clave pública y privada
        ### También calcula la función de Euler
        ttk.Button(gen_frame, text="Generar Claves", command=self.generate_keys).grid(row=1, column=0, columnspan=2, pady=10)
        
        self.key_status_label = ttk.Label(gen_frame, text="Estado: Sin claves generadas", foreground="red")
        self.key_status_label.grid(row=2, column=0, columnspan=2, pady=5)
        
        # Frame para guardar claves
        save_frame = ttk.LabelFrame(tab, text="Guardar Claves", padding=10)
        save_frame.pack(fill='x', padx=10, pady=10)
        
        ttk.Button(save_frame, text="Guardar Clave Privada", command=self.save_private_key).grid(row=0, column=0, padx=5, pady=5)
        ttk.Button(save_frame, text="Guardar Clave Pública", command=self.save_public_key).grid(row=0, column=1, padx=5, pady=5)
        
        # Frame para cargar claves
        load_frame = ttk.LabelFrame(tab, text="Cargar Claves", padding=10)
        load_frame.pack(fill='x', padx=10, pady=10)
        
        ttk.Button(load_frame, text="Cargar Clave Privada", command=self.load_private_key).grid(row=0, column=0, padx=5, pady=5)
        ttk.Button(load_frame, text="Cargar Clave Pública", command=self.load_public_key).grid(row=0, column=1, padx=5, pady=5)
        
        # Información de claves
        info_frame = ttk.LabelFrame(tab, text="Información de Claves", padding=10)
        info_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.key_info_text = scrolledtext.ScrolledText(info_frame, height=10, wrap=tk.WORD)
        self.key_info_text.pack(fill='both', expand=True)
        
    def create_encrypt_decrypt_tab(self):
        """Pestaña para cifrar y descifrar"""
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="Cifrar/Descifrar")
        
        # Frame para entrada
        input_frame = ttk.LabelFrame(tab, text="Mensaje de Entrada", padding=10)
        input_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.encrypt_input_text = scrolledtext.ScrolledText(input_frame, height=8, wrap=tk.WORD)
        self.encrypt_input_text.pack(fill='both', expand=True, pady=5)
        
        btn_frame = ttk.Frame(input_frame)
        btn_frame.pack(fill='x', pady=5)
        ttk.Button(btn_frame, text="Cargar desde Archivo", command=self.load_file_to_encrypt).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Cifrar", command=self.encrypt_message).pack(side='left', padx=5)
        ttk.Button(btn_frame, text="Descifrar", command=self.decrypt_message).pack(side='left', padx=5)
        
        # Frame para salida
        output_frame = ttk.LabelFrame(tab, text="Resultado", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.encrypt_output_text = scrolledtext.ScrolledText(output_frame, height=8, wrap=tk.WORD)
        self.encrypt_output_text.pack(fill='both', expand=True, pady=5)
        
        btn_frame2 = ttk.Frame(output_frame)
        btn_frame2.pack(fill='x', pady=5)
        ttk.Button(btn_frame2, text="Copiar al Portapapeles", command=self.copy_encrypt_output).pack(side='left', padx=5)
        ttk.Button(btn_frame2, text="Guardar en Archivo", command=self.save_encrypt_output).pack(side='left', padx=5)
        ttk.Button(btn_frame2, text="Limpiar", command=self.clear_encrypt_fields).pack(side='left', padx=5)
        
    def create_sign_verify_tab(self):
        """Pestaña para firmar y verificar"""
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="Firmar/Verificar")
        
        # Frame para mensaje
        message_frame = ttk.LabelFrame(tab, text="Mensaje", padding=10)
        message_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.sign_message_text = scrolledtext.ScrolledText(message_frame, height=6, wrap=tk.WORD)
        self.sign_message_text.pack(fill='both', expand=True, pady=5)
        
        btn_frame1 = ttk.Frame(message_frame)
        btn_frame1.pack(fill='x', pady=5)
        ttk.Button(btn_frame1, text="Cargar desde Archivo", command=self.load_file_to_sign).pack(side='left', padx=5)
        ttk.Button(btn_frame1, text="Firmar Mensaje", command=self.sign_message).pack(side='left', padx=5)
        
        # Frame para firma
        signature_frame = ttk.LabelFrame(tab, text="Firma Digital", padding=10)
        signature_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        self.signature_text = scrolledtext.ScrolledText(signature_frame, height=6, wrap=tk.WORD)
        self.signature_text.pack(fill='both', expand=True, pady=5)
        
        btn_frame2 = ttk.Frame(signature_frame)
        btn_frame2.pack(fill='x', pady=5)
        ttk.Button(btn_frame2, text="Verificar Firma", command=self.verify_signature).pack(side='left', padx=5)
        ttk.Button(btn_frame2, text="Guardar Firma", command=self.save_signature).pack(side='left', padx=5)
        ttk.Button(btn_frame2, text="Cargar Firma", command=self.load_signature).pack(side='left', padx=5)
        ttk.Button(btn_frame2, text="Limpiar", command=self.clear_sign_fields).pack(side='left', padx=5)
        
        # Frame para resultado de verificación
        result_frame = ttk.LabelFrame(tab, text="Resultado de Verificación", padding=10)
        result_frame.pack(fill='x', padx=10, pady=10)
        
        self.verify_result_label = ttk.Label(result_frame, text="", font=('Arial', 12, 'bold'))
        self.verify_result_label.pack(pady=10)
        
    def generate_keys(self):
        """Genera un par de claves RSA"""
        try:
            key_size = int(self.key_size_var.get())
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size,
                backend=default_backend()
            )
            self.public_key = self.private_key.public_key()
            
            self.key_status_label.config(text=f"Estado: Claves de {key_size} bits generadas", foreground="green")
            
            # Mostrar información
            private_pem = self.private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            public_pem = self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            
            self.key_info_text.delete(1.0, tk.END)
            self.key_info_text.insert(1.0, f"CLAVE PRIVADA:\n{private_pem.decode()}\n\nCLAVE PÚBLICA:\n{public_pem.decode()}")
            
            messagebox.showinfo("Éxito", f"Par de claves de {key_size} bits generado correctamente")
        except Exception as e:
            messagebox.showerror("Error", f"Error al generar claves: {str(e)}")
    
    def save_private_key(self):
        """Guarda la clave privada en un archivo"""
        if not self.private_key:
            messagebox.showwarning("Advertencia", "Primero debe generar o cargar un par de claves")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".pem",
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                pem = self.private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                )
                with open(filename, 'wb') as f:
                    f.write(pem)
                messagebox.showinfo("Éxito", "Clave privada guardada correctamente")
            except Exception as e:
                messagebox.showerror("Error", f"Error al guardar clave privada: {str(e)}")
    
    def save_public_key(self):
        """Guarda la clave pública en un archivo"""
        if not self.public_key:
            messagebox.showwarning("Advertencia", "Primero debe generar o cargar un par de claves")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".pem",
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                pem = self.public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                with open(filename, 'wb') as f:
                    f.write(pem)
                messagebox.showinfo("Éxito", "Clave pública guardada correctamente")
            except Exception as e:
                messagebox.showerror("Error", f"Error al guardar clave pública: {str(e)}")
    
    def load_private_key(self):
        """Carga la clave privada desde un archivo"""
        filename = filedialog.askopenfilename(
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'rb') as f:
                    self.private_key = serialization.load_pem_private_key(
                        f.read(),
                        password=None,
                        backend=default_backend()
                    )
                self.public_key = self.private_key.public_key()
                self.key_status_label.config(text="Estado: Clave privada cargada", foreground="green")
                messagebox.showinfo("Éxito", "Clave privada cargada correctamente")
                
                # Actualizar información
                private_pem = self.private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                )
                public_pem = self.public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                
                self.key_info_text.delete(1.0, tk.END)
                self.key_info_text.insert(1.0, f"CLAVE PRIVADA:\n{private_pem.decode()}\n\nCLAVE PÚBLICA:\n{public_pem.decode()}")
            except Exception as e:
                messagebox.showerror("Error", f"Error al cargar clave privada: {str(e)}")
    
    def load_public_key(self):
        """Carga la clave pública desde un archivo"""
        filename = filedialog.askopenfilename(
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'rb') as f:
                    self.public_key = serialization.load_pem_public_key(
                        f.read(),
                        backend=default_backend()
                    )
                self.key_status_label.config(text="Estado: Clave pública cargada", foreground="orange")
                messagebox.showinfo("Éxito", "Clave pública cargada correctamente")
                
                # Actualizar información
                public_pem = self.public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                
                self.key_info_text.delete(1.0, tk.END)
                self.key_info_text.insert(1.0, f"CLAVE PÚBLICA:\n{public_pem.decode()}")
            except Exception as e:
                messagebox.showerror("Error", f"Error al cargar clave pública: {str(e)}")
    
    def load_file_to_encrypt(self):
        """Carga el contenido de un archivo para cifrar"""
        filename = filedialog.askopenfilename(
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'r', encoding='utf-8') as f:
                    content = f.read()
                self.encrypt_input_text.delete(1.0, tk.END)
                self.encrypt_input_text.insert(1.0, content)
            except Exception as e:
                messagebox.showerror("Error", f"Error al cargar archivo: {str(e)}")
    

    ### Usa la clave pública al aplicar RSA de cifrado
    def encrypt_message(self):
        """Cifra el mensaje usando la clave pública"""
        if not self.public_key:
            messagebox.showwarning("Advertencia", "Primero debe generar o cargar una clave pública")
            return
        
        message = self.encrypt_input_text.get(1.0, tk.END).strip()
        if not message:
            messagebox.showwarning("Advertencia", "Ingrese un mensaje para cifrar")
            return
        
        try:
            encrypted = self.public_key.encrypt(
                message.encode(),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            # Convertir a hexadecimal para mostrar
            encrypted_hex = encrypted.hex()
            self.encrypt_output_text.delete(1.0, tk.END)
            self.encrypt_output_text.insert(1.0, encrypted_hex)
            messagebox.showinfo("Éxito", "Mensaje cifrado correctamente")
        except Exception as e:
            messagebox.showerror("Error", f"Error al cifrar: {str(e)}")
    
    def decrypt_message(self):
        """Descifra el mensaje usando la clave privada"""
        if not self.private_key:
            messagebox.showwarning("Advertencia", "Primero debe generar o cargar una clave privada")
            return
        
        encrypted_hex = self.encrypt_input_text.get(1.0, tk.END).strip()
        if not encrypted_hex:
            messagebox.showwarning("Advertencia", "Ingrese un mensaje cifrado para descifrar")
            return
        
        try:
            # Convertir de hexadecimal a bytes
            encrypted = bytes.fromhex(encrypted_hex)
            
            decrypted = self.private_key.decrypt(
                encrypted,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            self.encrypt_output_text.delete(1.0, tk.END)
            self.encrypt_output_text.insert(1.0, decrypted.decode())
            messagebox.showinfo("Éxito", "Mensaje descifrado correctamente")
        except Exception as e:
            messagebox.showerror("Error", f"Error al descifrar: {str(e)}\nVerifique que el texto esté en formato hexadecimal válido")
    
    def copy_encrypt_output(self):
        """Copia el resultado al portapapeles"""
        text = self.encrypt_output_text.get(1.0, tk.END).strip()
        if text:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            messagebox.showinfo("Éxito", "Texto copiado al portapapeles")
    
    def save_encrypt_output(self):
        """Guarda el resultado en un archivo"""
        text = self.encrypt_output_text.get(1.0, tk.END).strip()
        if not text:
            messagebox.showwarning("Advertencia", "No hay contenido para guardar")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(text)
                messagebox.showinfo("Éxito", "Archivo guardado correctamente")
            except Exception as e:
                messagebox.showerror("Error", f"Error al guardar archivo: {str(e)}")
    
    def clear_encrypt_fields(self):
        """Limpia los campos de cifrado/descifrado"""
        self.encrypt_input_text.delete(1.0, tk.END)
        self.encrypt_output_text.delete(1.0, tk.END)
    
    def load_file_to_sign(self):
        """Carga el contenido de un archivo para firmar"""
        filename = filedialog.askopenfilename(
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'r', encoding='utf-8') as f:
                    content = f.read()
                self.sign_message_text.delete(1.0, tk.END)
                self.sign_message_text.insert(1.0, content)
            except Exception as e:
                messagebox.showerror("Error", f"Error al cargar archivo: {str(e)}")
    
    def sign_message(self):
        """Firma el mensaje usando la clave privada"""
        if not self.private_key:
            messagebox.showwarning("Advertencia", "Primero debe generar o cargar una clave privada")
            return
        
        message = self.sign_message_text.get(1.0, tk.END).strip()
        if not message:
            messagebox.showwarning("Advertencia", "Ingrese un mensaje para firmar")
            return
        
        try:
            signature = self.private_key.sign(
                message.encode(),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            # Convertir a hexadecimal para mostrar
            signature_hex = signature.hex()
            self.signature_text.delete(1.0, tk.END)
            self.signature_text.insert(1.0, signature_hex)
            messagebox.showinfo("Éxito", "Mensaje firmado correctamente")
        except Exception as e:
            messagebox.showerror("Error", f"Error al firmar: {str(e)}")
    
    def verify_signature(self):
        """Verifica la firma usando la clave pública"""
        if not self.public_key:
            messagebox.showwarning("Advertencia", "Primero debe generar o cargar una clave pública")
            return
        
        message = self.sign_message_text.get(1.0, tk.END).strip()
        signature_hex = self.signature_text.get(1.0, tk.END).strip()
        
        if not message or not signature_hex:
            messagebox.showwarning("Advertencia", "Ingrese un mensaje y una firma para verificar")
            return
        
        try:
            # Convertir de hexadecimal a bytes
            signature = bytes.fromhex(signature_hex)
            
            self.public_key.verify(
                signature,
                message.encode(),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            self.verify_result_label.config(text="✓ FIRMA VÁLIDA", foreground="green")
            messagebox.showinfo("Éxito", "La firma es válida y auténtica")
        except InvalidSignature:
            self.verify_result_label.config(text="✗ FIRMA INVÁLIDA", foreground="red")
            messagebox.showerror("Error", "La firma no es válida. El mensaje ha sido modificado o la firma no corresponde.")
        except Exception as e:
            self.verify_result_label.config(text="✗ ERROR", foreground="red")
            messagebox.showerror("Error", f"Error al verificar firma: {str(e)}")
    
    def save_signature(self):
        """Guarda la firma en un archivo"""
        signature_hex = self.signature_text.get(1.0, tk.END).strip()
        if not signature_hex:
            messagebox.showwarning("Advertencia", "No hay firma para guardar")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".sig",
            filetypes=[("Signature files", "*.sig"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(signature_hex)
                messagebox.showinfo("Éxito", "Firma guardada correctamente")
            except Exception as e:
                messagebox.showerror("Error", f"Error al guardar firma: {str(e)}")
    
    def load_signature(self):
        """Carga una firma desde un archivo"""
        filename = filedialog.askopenfilename(
            filetypes=[("Signature files", "*.sig"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'r', encoding='utf-8') as f:
                    signature_hex = f.read()
                self.signature_text.delete(1.0, tk.END)
                self.signature_text.insert(1.0, signature_hex)
                messagebox.showinfo("Éxito", "Firma cargada correctamente")
            except Exception as e:
                messagebox.showerror("Error", f"Error al cargar firma: {str(e)}")
    
    def clear_sign_fields(self):
        """Limpia los campos de firma/verificación"""
        self.sign_message_text.delete(1.0, tk.END)
        self.signature_text.delete(1.0, tk.END)
        self.verify_result_label.config(text="")

if __name__ == "__main__":
    root = tk.Tk()
    app = CryptoApp(root)
    root.mainloop()